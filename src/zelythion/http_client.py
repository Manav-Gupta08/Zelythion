"""
Zelythion bounded HTTP client.

This is the single point of contact for all outbound HTTP traffic during a scan.
Every request, including each redirect hop, passes through the same controls.

Safety properties guaranteed by this client:

1. Scope enforcement:   every URL is validated against ScopeSpec before sending.
2. Address validation:  connections only go to resolved addresses that passed
                        validation (see zelythion.transport).
3. TLS verification:    ON by default; ScanConfig only allows turning it off in
                        lab mode.
4. Redirect safety:     out-of-scope destinations raise RedirectOutOfScopeError.
5. Response size cap:   bodies are streamed, and reading stops as soon as the
                        decompressed size passes max_response_size.
6. Timeouts:            connect, read, and total body time are all bounded.
7. Redaction:           cookie values and other sensitive headers are redacted
                        before a response leaves this module, as are the scan's
                        own login credentials wherever the target repeats them.
8. Concurrency limit:   a semaphore caps simultaneous requests.
9. Rate limiting:       a token bucket enforces requests_per_second.
10. Request budget:     max_requests is a hard ceiling that includes redirects.
"""

from __future__ import annotations

import http.cookiejar
import logging
import ssl
import threading
import time
import urllib.parse
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import cached_property

import httpx

from zelythion import __version__
from zelythion.auth import Credentials
from zelythion.config import ScanConfig
from zelythion.errors import (
    ConnectionError,
    DecompressionError,
    HttpClientError,
    RedirectOutOfScopeError,
    RequestBudgetExceededError,
    RequestTimeoutError,
    ResponseSizeError,
    ScopeError,
    TlsError,
    TooManyRedirectsError,
    ZelythionError,
)
from zelythion.page import HtmlPage, parse_html
from zelythion.scope import ScopeSpec, ScopeValidator
from zelythion.transport import AddressPinningTransport, is_tls_failure
from zelythion.utils import display_url, redact_headers, redact_set_cookie

logger = logging.getLogger(__name__)

# Transparent about being a scanner, so that operators can identify the traffic.
USER_AGENT = f"Zelythion/{__version__} (security scanner; authorized use only)"

_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})


# ---------------------------------------------------------------------------
# Response wrapper
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SetCookie:
    """A Set-Cookie header with its value redacted, and the URL that sent it."""

    url: str
    header: str


@dataclass(frozen=True)
class TlsInfo:
    """Properties of the TLS connection a response arrived on."""

    certificate_expires_at: datetime | None
    """Certificate expiry, or None if the certificate was not verified."""


@dataclass
class HttpResponse:
    """
    Sanitized HTTP response returned by BoundedHttpClient.

    - Header names are lowercase, and sensitive header values are redacted.
    - set_cookies has one entry per Set-Cookie header, including those sent by
      redirects on the way to this response. own_cookies are those of this response.
    - with_authorization tells whether the request had an Authorization header.
    - redirect_chain lists the URLs that redirected here, oldest first.
    - rendered_url is where the page's own scripts led, if it was rendered.
    - is_script tells that a page loads this as a script, whatever its Content-Type is.
    """

    url: str
    status_code: int
    headers: dict[str, str]
    body: bytes
    redirect_chain: list[str] = field(default_factory=list)
    set_cookies: list[SetCookie] = field(default_factory=list)
    own_cookies: list[SetCookie] = field(default_factory=list)
    with_authorization: bool = False
    elapsed_ms: float = 0.0
    tls: TlsInfo | None = None
    rendered_url: str | None = None
    is_script: bool = False

    @cached_property
    def text(self) -> str:
        """The body decoded as UTF-8, replacing undecodable bytes."""
        return self.body.decode("utf-8", errors="replace")

    @cached_property
    def page(self) -> HtmlPage:
        """The body parsed as HTML."""
        return parse_html(self.text)

    def add_rendered(self, page: HtmlPage, url: str) -> None:
        """Add what the page's scripts produced to the page."""
        self.page = self.page.merged_with(page)
        self.rendered_url = url

    @property
    def content_type(self) -> str:
        """Return the Content-Type header value (lowercase, stripped)."""
        return self.headers.get("content-type", "").lower().strip()

    @property
    def is_https(self) -> bool:
        return self.url.startswith("https://")

    def is_html(self) -> bool:
        return "text/html" in self.content_type

    def header(self, name: str) -> str | None:
        """Case-insensitive header lookup."""
        return self.headers.get(name.lower())


# ---------------------------------------------------------------------------
# Token bucket rate limiter
# ---------------------------------------------------------------------------


class _TokenBucket:
    """
    Thread-safe token-bucket rate limiter.

    Allows bursts of up to one second's worth of requests, then `rate` requests
    per second. The balance may go negative: each waiting caller reserves its
    token up front, so concurrent callers queue instead of sharing one token.
    """

    def __init__(self, rate: float) -> None:
        self._rate = rate
        self._capacity = max(1.0, rate)
        self._tokens = self._capacity
        self._last_refill = time.monotonic()
        self._lock = threading.Lock()

    def consume(self) -> None:
        """Take one token, sleeping until it has been earned."""
        with self._lock:
            now = time.monotonic()
            earned = (now - self._last_refill) * self._rate
            self._tokens = min(self._capacity, self._tokens + earned) - 1.0
            self._last_refill = now
            wait_time = -self._tokens / self._rate
        if wait_time > 0:
            time.sleep(wait_time)


# ---------------------------------------------------------------------------
# Bounded HTTP client
# ---------------------------------------------------------------------------


class BoundedHttpClient:
    """
    Synchronous, thread-safe HTTP client with enforced safety boundaries.

    Instantiate once per scan. Call `.get()` for each URL.
    Call `.close()` (or use as a context manager) when done.

    Args:
        config: Limits and timeouts to enforce.
        scope: Hosts and ports that may be contacted.
        transport: Replaces the network layer, for testing.
    """

    def __init__(
        self,
        config: ScanConfig,
        scope: ScopeSpec,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._config = config
        self._scope = scope
        self._validator = ScopeValidator(lab_mode=config.lab_mode)

        self._credentials = Credentials(config.target, config.auth_headers)

        self._semaphore = threading.Semaphore(config.max_concurrency)
        self._rate_limiter = _TokenBucket(rate=config.requests_per_second)

        self._request_count = 0
        self._count_lock = threading.Lock()

        if transport is None:
            transport = AddressPinningTransport(
                inner=httpx.HTTPTransport(
                    verify=config.verify_tls,
                    limits=httpx.Limits(
                        max_connections=config.max_concurrency,
                        max_keepalive_connections=config.max_concurrency,
                    ),
                ),
                validator=self._validator,
            )

        # With a login, the supplied cookies are sent as they are. Ignore those that
        # the site sets, which might otherwise go out over plain HTTP.
        refuse_all = http.cookiejar.DefaultCookiePolicy(allowed_domains=[])
        cookies = http.cookiejar.CookieJar(refuse_all) if self._credentials else None

        self._client = httpx.Client(
            transport=transport,
            timeout=httpx.Timeout(config.timeout, connect=config.connect_timeout),
            follow_redirects=False,  # Redirects are followed here, with scope checks.
            trust_env=False,
            cookies=cookies,
            headers={
                "User-Agent": USER_AGENT,
                # Leaves out brotli and zstd, whose compression ratios would let a
                # single network read expand to gigabytes.
                "Accept-Encoding": "gzip, deflate",
            },
        )

    def __enter__(self) -> BoundedHttpClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        self._client.close()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    @property
    def request_count(self) -> int:
        """Total requests sent so far in this scan, including redirects."""
        with self._count_lock:
            return self._request_count

    def get(
        self,
        url: str,
        *,
        follow_redirects: bool | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> HttpResponse:
        """
        Perform a scope-validated, bounded GET request.

        Args:
            url: URL to fetch. Must be in scope.
            follow_redirects: Overrides ScanConfig.follow_redirects.
            headers: Additional request headers. They cannot replace the login.

        Raises:
            ScopeError: The URL is outside the authorized scope, or its host
                resolves to an unsafe address.
            RedirectOutOfScopeError: A redirect hop is outside scope.
            TooManyRedirectsError: More redirects than max_redirects.
            RequestBudgetExceededError: max_requests has been reached.
            RequestTimeoutError: The request exceeded a timeout.
            TlsError: TLS handshake or certificate verification failed.
            ConnectionError: The connection could not be established.
            ResponseSizeError: The body exceeded max_response_size.
            DecompressionError: The body could not be decompressed.
            HttpClientError: Any other transport or protocol failure.
        """
        try:
            return self._get(url, follow_redirects, headers or {})
        except ZelythionError as exc:
            # Messages quote the target, which may have repeated the credentials.
            message = self._credentials.scrub(str(exc))
            if message == str(exc):
                raise
            raise type(exc)(message) from None

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    def _get(
        self, url: str, follow_redirects: bool | None, headers: Mapping[str, str]
    ) -> HttpResponse:
        if follow_redirects is None:
            follow_redirects = self._config.follow_redirects

        current_url = self._validator.validate_url_in_scope(url, self._scope)
        redirect_chain: list[str] = []
        set_cookies: list[SetCookie] = []

        with self._semaphore:
            while True:
                response, location = self._send(current_url, headers)
                response.own_cookies = response.set_cookies
                set_cookies.extend(response.set_cookies)

                if not follow_redirects or response.status_code not in _REDIRECT_STATUSES:
                    response.redirect_chain = redirect_chain
                    response.set_cookies = set_cookies
                    return response

                redirect_chain.append(self._credentials.scrub(current_url))
                if len(redirect_chain) > self._config.max_redirects:
                    raise TooManyRedirectsError(
                        f"Exceeded max_redirects={self._config.max_redirects} "
                        f"following {self._display(url)}"
                    )
                current_url = self._validate_redirect(current_url, location)

    def _display(self, url: str) -> str:
        """Return a URL for messages. Scrubbed first, because display_url() shortens it."""
        return display_url(self._credentials.scrub(url))

    def _validate_redirect(self, source: str, location: str) -> str:
        """Resolve a Location header against its source and check it is in scope."""
        if not location:
            raise HttpClientError(f"Redirect from {self._display(source)} has no Location header.")
        try:
            destination = urllib.parse.urljoin(source, location)
        except ValueError as exc:
            raise HttpClientError(
                f"Redirect from {self._display(source)} has an invalid Location: {exc}"
            ) from exc

        logger.debug("Redirect: %s -> %s", self._display(source), self._display(destination))
        try:
            return self._validator.validate_url_in_scope(destination, self._scope)
        except ScopeError as exc:
            # The reason quotes a shortened URL, which could end in part of a secret.
            has_secret = self._credentials.scrub(destination) != destination
            reason = "it leaves the scan scope." if has_secret else str(exc)
            raise RedirectOutOfScopeError(
                f"Redirect from {self._display(source)} was not followed: {reason}"
            ) from exc

    def _reserve_request(self) -> None:
        """Count a request against the budget before it is sent."""
        with self._count_lock:
            if self._request_count >= self._config.max_requests:
                raise RequestBudgetExceededError(
                    f"Request budget exhausted: max_requests={self._config.max_requests} reached."
                )
            self._request_count += 1

    def _send(self, url: str, headers: Mapping[str, str]) -> tuple[HttpResponse, str]:
        """
        Send one GET request and read the response, mapping httpx exceptions.

        Returns the sanitized response and the unredacted Location header, which
        is needed to follow a redirect but must not end up in evidence.
        """
        self._reserve_request()
        self._rate_limiter.consume()

        target = self._display(url)
        started = time.monotonic()
        try:
            all_headers = httpx.Headers(headers)
            all_headers.update(self._credentials.headers_for(url))
            with self._client.stream("GET", url, headers=all_headers) as response:
                tls = _tls_info(response)
                body = self._read_body(response, target)
        except ZelythionError:
            raise
        except httpx.TimeoutException as exc:
            raise RequestTimeoutError(f"Request to {target} timed out: {exc}") from exc
        except httpx.DecodingError as exc:
            raise DecompressionError(f"Could not decompress {target}: {exc}") from exc
        except httpx.TransportError as exc:
            if is_tls_failure(exc):
                raise TlsError(f"TLS error for {target}: {exc}") from exc
            if isinstance(exc, httpx.ConnectError):
                raise ConnectionError(f"Could not connect to {target}: {exc}") from exc
            raise HttpClientError(f"Request to {target} failed: {exc}") from exc
        except Exception as exc:
            raise HttpClientError(
                f"Request to {target} failed: {type(exc).__name__}: {exc}"
            ) from exc

        scrub = self._credentials.scrub
        sanitized = HttpResponse(
            url=scrub(url),
            status_code=response.status_code,
            headers=redact_headers({k: scrub(v) for k, v in response.headers.items()}),
            body=self._credentials.scrub_bytes(body),
            set_cookies=[
                SetCookie(scrub(url), scrub(redact_set_cookie(header)))
                for header in response.headers.get_list("set-cookie")
            ],
            with_authorization="authorization" in response.request.headers,
            elapsed_ms=(time.monotonic() - started) * 1000.0,
            tls=tls,
        )
        return sanitized, response.headers.get("location", "").strip()

    def _read_body(self, response: httpx.Response, target: str) -> bytes:
        """
        Stream the decompressed body, enforcing the size cap and a total time limit.

        The read timeout alone is not enough: it restarts with every chunk, so a
        server sending one byte at a time could hold the connection open forever.
        """
        max_size = self._config.max_response_size
        deadline = time.monotonic() + self._config.timeout
        body = bytearray()

        for chunk in response.iter_bytes():
            body += chunk
            if len(body) > max_size:
                raise ResponseSizeError(
                    f"Response body exceeds max_response_size ({max_size} bytes) for {target}"
                )
            if time.monotonic() > deadline:
                raise RequestTimeoutError(
                    f"Response from {target} was not complete after {self._config.timeout:g}s"
                )
        return bytes(body)


def _tls_info(response: httpx.Response) -> TlsInfo | None:
    """Read the certificate expiry from an open connection."""
    stream = response.extensions.get("network_stream")
    ssl_object = stream.get_extra_info("ssl_object") if stream is not None else None
    if ssl_object is None:
        return None
    # Empty when verification is off, because the certificate is then unchecked.
    not_after = (ssl_object.getpeercert() or {}).get("notAfter")
    return TlsInfo(
        certificate_expires_at=(
            datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after), tz=UTC)
            if not_after
            else None
        ),
    )
