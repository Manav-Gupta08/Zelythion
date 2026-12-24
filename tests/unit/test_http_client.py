"""
Unit tests for the Zelythion bounded HTTP client.

All tests use httpx.MockTransport — no live network requests are made.
Tests verify:
  - Normal GET requests return correct status and body.
  - Response size limit enforcement.
  - Out-of-scope URL rejection before any request is sent.
  - Redirect following within scope.
  - Out-of-scope redirect blocking.
  - Redirect loop detection via max_redirects.
  - Missing Location header on redirect response.
  - Request budget exhaustion.
  - Sensitive header redaction on responses.
  - Rate-limiter and concurrency objects are constructed correctly.
  - Redaction utilities work independently.
"""

from __future__ import annotations

import gzip
import ssl
import threading
from collections.abc import Callable, Iterator

import httpx
import pytest

from zelythion import http_client
from zelythion.config import ScanConfig
from zelythion.errors import (
    ConnectionError,
    DecompressionError,
    HttpClientError,
    RedirectOutOfScopeError,
    RequestBudgetExceededError,
    RequestTimeoutError,
    ResponseSizeError,
    TlsError,
    TooManyRedirectsError,
)
from zelythion.http_client import BoundedHttpClient, SetCookie, _TokenBucket
from zelythion.scope import ScopeSpec, ScopeValidator
from zelythion.utils import (
    is_sensitive_header,
    redact_headers,
    redact_url_query_params,
    safe_excerpt,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_client(
    transport: httpx.BaseTransport,
    target: str = "https://example.com",
    max_response_size: int = 5 * 1024 * 1024,
    max_redirects: int = 5,
    max_requests: int = 200,
    requests_per_second: float = 50.0,  # fast for tests
) -> tuple[BoundedHttpClient, ScopeSpec]:
    """Build a BoundedHttpClient with a mock transport injected."""
    config = ScanConfig(
        target=target,
        max_response_size=max_response_size,
        max_redirects=max_redirects,
        max_requests=max_requests,
        requests_per_second=requests_per_second,
    )
    scope = ScopeValidator().build_scope_from_target(target)
    return BoundedHttpClient(config=config, scope=scope, transport=transport), scope


HandlerFn = Callable[[httpx.Request], httpx.Response]


def _transport(handler: HandlerFn) -> httpx.MockTransport:
    """Wrap a handler function in a MockTransport."""
    return httpx.MockTransport(handler)


# ---------------------------------------------------------------------------
# Normal GET
# ---------------------------------------------------------------------------


class TestNormalGet:
    def test_200_response_returned(self) -> None:
        def handler(req: httpx.Request) -> httpx.Response:
            return httpx.Response(200, text="Hello, Zelythion!")

        client, _ = _make_client(_transport(handler))
        with client:
            resp = client.get("https://example.com/")

        assert resp.status_code == 200
        assert b"Hello, Zelythion!" in resp.body
        assert resp.text == "Hello, Zelythion!"

    def test_404_response_returned(self) -> None:
        def handler(req: httpx.Request) -> httpx.Response:
            return httpx.Response(404, text="Not Found")

        client, _ = _make_client(_transport(handler))
        with client:
            resp = client.get("https://example.com/missing")

        assert resp.status_code == 404

    def test_request_count_incremented(self) -> None:
        def handler(req: httpx.Request) -> httpx.Response:
            return httpx.Response(200, text="ok")

        client, _ = _make_client(_transport(handler))
        with client:
            client.get("https://example.com/")
            client.get("https://example.com/page2")

        assert client.request_count == 2

    def test_elapsed_ms_recorded(self) -> None:
        def handler(req: httpx.Request) -> httpx.Response:
            return httpx.Response(200, text="ok")

        client, _ = _make_client(_transport(handler))
        with client:
            resp = client.get("https://example.com/")

        assert resp.elapsed_ms >= 0.0

    def test_redirect_chain_empty_on_direct_response(self) -> None:
        def handler(req: httpx.Request) -> httpx.Response:
            return httpx.Response(200, text="direct")

        client, _ = _make_client(_transport(handler))
        with client:
            resp = client.get("https://example.com/")

        assert resp.redirect_chain == []

    def test_headers_returned_lowercase(self) -> None:
        def handler(req: httpx.Request) -> httpx.Response:
            return httpx.Response(200, headers={"X-Custom-Header": "value"}, text="ok")

        client, _ = _make_client(_transport(handler))
        with client:
            resp = client.get("https://example.com/")

        assert "x-custom-header" in resp.headers

    def test_helper_methods_on_response(self) -> None:
        def handler(req: httpx.Request) -> httpx.Response:
            return httpx.Response(200, headers={"content-type": "text/html"}, text="<html/>")

        client, _ = _make_client(_transport(handler))
        with client:
            resp = client.get("https://example.com/")

        assert resp.is_html()
        assert resp.header("content-type") == "text/html"
        assert resp.header("nonexistent") is None


# ---------------------------------------------------------------------------
# Scope enforcement
# ---------------------------------------------------------------------------


class TestScopeEnforcement:
    def test_out_of_scope_url_rejected_before_request(self) -> None:
        requests_made: list[str] = []

        def handler(req: httpx.Request) -> httpx.Response:
            requests_made.append(str(req.url))
            return httpx.Response(200, text="ok")

        client, _ = _make_client(_transport(handler))
        with client:
            with pytest.raises(Exception):  # ScopeError or subclass
                client.get("https://evil.com/steal")

        # No network request should have been made.
        assert requests_made == []

    def test_private_ip_rejected_before_request(self) -> None:
        requests_made: list[str] = []

        def handler(req: httpx.Request) -> httpx.Response:
            requests_made.append(str(req.url))
            return httpx.Response(200, text="ok")

        client, _ = _make_client(_transport(handler))
        with client:
            with pytest.raises(Exception):
                client.get("https://192.168.1.1/admin")

        assert requests_made == []


# ---------------------------------------------------------------------------
# Response size limits
# ---------------------------------------------------------------------------


class TestResponseSizeLimits:
    def test_response_within_limit_succeeds(self) -> None:
        body = b"A" * 1024  # 1 KB

        def handler(req: httpx.Request) -> httpx.Response:
            return httpx.Response(200, content=body)

        client, _ = _make_client(_transport(handler), max_response_size=2048)
        with client:
            resp = client.get("https://example.com/")

        assert len(resp.body) == 1024

    def test_response_exceeding_limit_raises(self) -> None:
        body = b"B" * 10_000  # 10 KB

        def handler(req: httpx.Request) -> httpx.Response:
            return httpx.Response(200, content=body)

        client, _ = _make_client(_transport(handler), max_response_size=1024)
        with client:
            with pytest.raises(ResponseSizeError):
                client.get("https://example.com/big")


# ---------------------------------------------------------------------------
# Redirect handling
# ---------------------------------------------------------------------------


class TestRedirectHandling:
    def test_in_scope_redirect_followed(self) -> None:
        call_count = 0

        def handler(req: httpx.Request) -> httpx.Response:
            nonlocal call_count
            call_count += 1
            if str(req.url).endswith("/start"):
                return httpx.Response(
                    302,
                    headers={"location": "https://example.com/destination"},
                    text="",
                )
            return httpx.Response(200, text="arrived")

        client, _ = _make_client(_transport(handler))
        with client:
            resp = client.get("https://example.com/start")

        assert resp.status_code == 200
        assert resp.text == "arrived"
        assert "https://example.com/start" in resp.redirect_chain
        assert call_count == 2

    def test_relative_redirect_resolved_correctly(self) -> None:
        def handler(req: httpx.Request) -> httpx.Response:
            if str(req.url).endswith("/old"):
                return httpx.Response(
                    301,
                    headers={"location": "/new"},
                    text="",
                )
            return httpx.Response(200, text="new page")

        client, _ = _make_client(_transport(handler))
        with client:
            resp = client.get("https://example.com/old")

        assert resp.status_code == 200
        assert resp.text == "new page"

    def test_out_of_scope_redirect_blocked(self) -> None:
        def handler(req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                302,
                headers={"location": "https://attacker.com/steal"},
                text="",
            )

        client, _ = _make_client(_transport(handler))
        with client:
            with pytest.raises(RedirectOutOfScopeError):
                client.get("https://example.com/start")

    def test_private_ip_redirect_blocked(self) -> None:
        def handler(req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                301,
                headers={"location": "https://192.168.1.1/admin"},
                text="",
            )

        client, _ = _make_client(_transport(handler))
        with client:
            with pytest.raises(RedirectOutOfScopeError):
                client.get("https://example.com/path")

    def test_too_many_redirects_raises(self) -> None:
        def handler(req: httpx.Request) -> httpx.Response:
            # Always redirect back to same path — infinite loop.
            return httpx.Response(
                302,
                headers={"location": "https://example.com/loop"},
                text="",
            )

        client, _ = _make_client(_transport(handler), max_redirects=3)
        with client:
            with pytest.raises(TooManyRedirectsError):
                client.get("https://example.com/loop")

    def test_redirect_missing_location_raises(self) -> None:
        def handler(req: httpx.Request) -> httpx.Response:
            return httpx.Response(302, text="")  # No Location header

        client, _ = _make_client(_transport(handler))
        with client:
            with pytest.raises(HttpClientError):
                client.get("https://example.com/start")


# ---------------------------------------------------------------------------
# Request budget
# ---------------------------------------------------------------------------


class TestRequestBudget:
    def test_budget_exhausted_raises(self) -> None:
        def handler(req: httpx.Request) -> httpx.Response:
            return httpx.Response(200, text="ok")

        client, _ = _make_client(_transport(handler), max_requests=2)
        with client:
            client.get("https://example.com/a")
            client.get("https://example.com/b")
            with pytest.raises(HttpClientError, match="budget"):
                client.get("https://example.com/c")


# ---------------------------------------------------------------------------
# Sensitive header redaction
# ---------------------------------------------------------------------------


class TestHeaderRedaction:
    def test_authorization_header_redacted(self) -> None:
        headers = {
            "Authorization": "Bearer supersecret",
            "Content-Type": "application/json",
        }
        redacted = redact_headers(headers)
        assert redacted["authorization"] == "[REDACTED]"
        assert redacted["content-type"] == "application/json"

    def test_cookie_header_redacted(self) -> None:
        headers = {"Cookie": "session=abc123; csrf=xyz"}
        redacted = redact_headers(headers)
        assert redacted["cookie"] == "[REDACTED]"

    def test_non_sensitive_headers_preserved(self) -> None:
        headers = {"Accept": "text/html", "X-Custom": "visible"}
        redacted = redact_headers(headers)
        assert redacted["accept"] == "text/html"
        assert redacted["x-custom"] == "visible"

    def test_set_cookie_redacted_in_response(self) -> None:
        def handler(req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers={"set-cookie": "session=secret; Path=/; HttpOnly"},
                text="ok",
            )

        client, _ = _make_client(_transport(handler))
        with client:
            resp = client.get("https://example.com/")

        assert resp.headers.get("set-cookie") == "[REDACTED]"


# ---------------------------------------------------------------------------
# Redaction utility tests
# ---------------------------------------------------------------------------


class TestRedactionUtils:
    def test_sensitive_query_param_redacted(self) -> None:
        url = redact_url_query_params("https://example.com/login?token=secret&page=1")
        assert "REDACTED" in url
        assert "page=1" in url
        assert "secret" not in url

    def test_non_sensitive_params_preserved(self) -> None:
        url = redact_url_query_params("https://example.com/?q=search&sort=asc")
        assert "q=search" in url
        assert "sort=asc" in url

    def test_url_without_params_unchanged(self) -> None:
        url = redact_url_query_params("https://example.com/page")
        assert url == "https://example.com/page"

    def test_bearer_token_redacted_in_body(self) -> None:
        text = "HTTP/1.1 200 OK\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc.sig"
        result = safe_excerpt(text)
        assert "eyJhbGciOiJIUzI1NiJ9" not in result

    def test_body_truncated_at_max_length(self) -> None:
        text = "A" * 5000
        result = safe_excerpt(text, max_length=100)
        assert len(result) <= 100

    def test_is_sensitive_header_true(self) -> None:
        assert is_sensitive_header("Authorization")
        assert is_sensitive_header("COOKIE")
        assert is_sensitive_header("set-cookie")

    def test_is_sensitive_header_false(self) -> None:
        assert not is_sensitive_header("Content-Type")
        assert not is_sensitive_header("X-Frame-Options")


# ---------------------------------------------------------------------------
# Streaming limits
# ---------------------------------------------------------------------------


class _ChunkStream(httpx.SyncByteStream):
    """Response body that counts how many chunks were pulled from it."""

    def __init__(self, chunk: bytes, count: int, on_chunk: Callable[[], None] | None = None):
        self._chunk = chunk
        self._count = count
        self._on_chunk = on_chunk
        self.pulled = 0

    def __iter__(self) -> Iterator[bytes]:
        for _ in range(self._count):
            self.pulled += 1
            if self._on_chunk:
                self._on_chunk()
            yield self._chunk


class _FakeClock:
    """Stands in for the time module, so that no test has to wait."""

    def __init__(self) -> None:
        self.now = 1000.0
        self.sleeps: list[float] = []

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


@pytest.fixture()
def clock(monkeypatch: pytest.MonkeyPatch) -> _FakeClock:
    fake = _FakeClock()
    monkeypatch.setattr(http_client, "time", fake)
    return fake


class TestStreamingLimits:
    def test_reading_stops_once_the_size_cap_is_passed(self) -> None:
        stream = _ChunkStream(b"x" * 1024, count=10_000)
        client, _ = _make_client(
            _transport(lambda req: httpx.Response(200, stream=stream)), max_response_size=4096
        )
        with client, pytest.raises(ResponseSizeError):
            client.get("https://example.com/")
        assert stream.pulled == 5

    def test_size_cap_applies_to_decompressed_bytes(self) -> None:
        body = gzip.compress(b"\0" * 1_000_000)
        assert len(body) < 4096
        client, _ = _make_client(
            _transport(
                lambda req: httpx.Response(200, headers={"content-encoding": "gzip"}, content=body)
            ),
            max_response_size=4096,
        )
        with client, pytest.raises(ResponseSizeError):
            client.get("https://example.com/")

    def test_slow_drip_response_times_out(self, clock: _FakeClock) -> None:
        def wait() -> None:
            clock.now += 3.0  # Well within the 10 second read timeout each time.

        stream = _ChunkStream(b"x", count=1000, on_chunk=wait)
        client, _ = _make_client(_transport(lambda req: httpx.Response(200, stream=stream)))
        with client, pytest.raises(RequestTimeoutError):
            client.get("https://example.com/")
        assert stream.pulled == 4

    def test_corrupt_compression_reported(self) -> None:
        def handler(req: httpx.Request) -> httpx.Response:
            stream = _ChunkStream(b"not gzip", count=1)
            return httpx.Response(200, headers={"content-encoding": "gzip"}, stream=stream)

        client, _ = _make_client(_transport(handler))
        with client, pytest.raises(DecompressionError):
            client.get("https://example.com/")


# ---------------------------------------------------------------------------
# Rate limiting and budget
# ---------------------------------------------------------------------------


class TestRateLimiter:
    def test_burst_then_steady_rate(self, clock: _FakeClock) -> None:
        bucket = _TokenBucket(rate=5.0)
        for _ in range(25):
            bucket.consume()
        # 5 requests in the initial burst, then 20 at 5 per second.
        assert clock.now - 1000.0 == pytest.approx(4.0)

    def test_slow_rate_does_not_delay_the_first_request(self, clock: _FakeClock) -> None:
        bucket = _TokenBucket(rate=0.1)
        bucket.consume()
        assert clock.sleeps == []
        bucket.consume()
        assert clock.sleeps == [pytest.approx(10.0)]

    def test_idle_time_does_not_build_up_a_larger_burst(self, clock: _FakeClock) -> None:
        bucket = _TokenBucket(rate=2.0)
        clock.now += 3600
        for _ in range(3):
            bucket.consume()
        assert clock.sleeps == [pytest.approx(0.5)]

    def test_concurrent_callers_each_reserve_a_token(self, monkeypatch: pytest.MonkeyPatch) -> None:
        sleeps: list[float] = []
        monkeypatch.setattr("zelythion.http_client.time.sleep", sleeps.append)
        bucket = _TokenBucket(rate=1.0)
        threads = [threading.Thread(target=bucket.consume) for _ in range(5)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert sorted(round(s) for s in sleeps) == [1, 2, 3, 4]


class TestBudgetCountsEveryRequest:
    def test_redirects_count_against_the_budget(self) -> None:
        def handler(req: httpx.Request) -> httpx.Response:
            return httpx.Response(302, headers={"location": f"{req.url.path}x"})

        client, _ = _make_client(_transport(handler), max_requests=3, max_redirects=10)
        with client, pytest.raises(RequestBudgetExceededError):
            client.get("https://example.com/a")
        assert client.request_count == 3

    def test_failed_requests_count_against_the_budget(self) -> None:
        def handler(req: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("refused")

        client, _ = _make_client(_transport(handler), max_requests=1)
        with client:
            with pytest.raises(ConnectionError):
                client.get("https://example.com/")
            with pytest.raises(RequestBudgetExceededError):
                client.get("https://example.com/")


# ---------------------------------------------------------------------------
# Error classification
# ---------------------------------------------------------------------------


class TestErrorMapping:
    @pytest.mark.parametrize(
        ("raised", "expected"),
        [
            (httpx.ReadTimeout("slow"), RequestTimeoutError),
            (httpx.ConnectTimeout("slow"), RequestTimeoutError),
            (httpx.ConnectError("refused"), ConnectionError),
            (httpx.RemoteProtocolError("garbage"), HttpClientError),
            (RuntimeError("unexpected"), HttpClientError),
        ],
    )
    def test_transport_errors_mapped(
        self, raised: Exception, expected: type[HttpClientError]
    ) -> None:
        def handler(req: httpx.Request) -> httpx.Response:
            raise raised

        client, _ = _make_client(_transport(handler))
        with client, pytest.raises(expected) as error:
            client.get("https://example.com/?token=SUPERSECRET")
        assert type(error.value) is expected
        assert "SUPERSECRET" not in str(error.value)

    def test_certificate_failure_is_a_tls_error(self) -> None:
        def handler(req: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("failed") from ssl.SSLCertVerificationError("expired")

        client, _ = _make_client(_transport(handler))
        with client, pytest.raises(TlsError):
            client.get("https://example.com/")


# ---------------------------------------------------------------------------
# Cookies and redirects
# ---------------------------------------------------------------------------


class TestCookiesAndRedirects:
    def test_every_set_cookie_header_kept_separately_without_values(self) -> None:
        def handler(req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers=[
                    ("set-cookie", "sid=SECRET1; Expires=Wed, 21 Oct 2065 07:28:00 GMT"),
                    ("set-cookie", "theme=SECRET2; Secure"),
                ],
            )

        client, _ = _make_client(_transport(handler))
        with client:
            response = client.get("https://example.com/")
        assert response.set_cookies == [
            SetCookie(
                "https://example.com/", "sid=[REDACTED]; Expires=Wed, 21 Oct 2065 07:28:00 GMT"
            ),
            SetCookie("https://example.com/", "theme=[REDACTED]; Secure"),
        ]

    def test_cookies_from_redirect_hops_included(self) -> None:
        def handler(req: httpx.Request) -> httpx.Response:
            if req.url.path == "/":
                return httpx.Response(302, headers={"location": "/en", "set-cookie": "sid=x"})
            return httpx.Response(200)

        client, _ = _make_client(_transport(handler))
        with client:
            response = client.get("https://example.com/")
        assert response.url == "https://example.com/en"
        assert response.set_cookies == [SetCookie("https://example.com/", "sid=[REDACTED]")]

    def test_token_in_redirect_followed_intact_but_hidden_from_evidence(self) -> None:
        def handler(req: httpx.Request) -> httpx.Response:
            if req.url.path == "/":
                return httpx.Response(302, headers={"location": "/cb?token=abc123"})
            assert req.url.params["token"] == "abc123"
            return httpx.Response(200)

        client, _ = _make_client(_transport(handler))
        with client:
            assert client.get("https://example.com/").status_code == 200
            unfollowed = client.get("https://example.com/", follow_redirects=False)
        assert unfollowed.status_code == 302
        assert unfollowed.headers["location"] == "/cb?token=REDACTED"

    @pytest.mark.parametrize(
        "location",
        [
            "http://[broken",
            "https://user:pw@example.com/",  # pragma: allowlist secret
        ],
    )
    def test_hostile_location_header_rejected(self, location: str) -> None:
        client, _ = _make_client(
            _transport(lambda req: httpx.Response(302, headers={"location": location}))
        )
        with client, pytest.raises(HttpClientError):
            client.get("https://example.com/")
