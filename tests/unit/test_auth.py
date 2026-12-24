"""
Tests for scanning with a login.

Credentials must reach the target, and nothing else: not another host, not a
plain HTTP connection, and not a report.
"""

from __future__ import annotations

import base64
import urllib.parse
from collections.abc import Callable
from pathlib import Path

import httpx
import pytest
from pydantic import SecretStr, ValidationError

from zelythion.auth import Credentials, is_login_url, parse_auth_headers
from zelythion.config import ScanConfig
from zelythion.errors import RedirectOutOfScopeError
from zelythion.http_client import BoundedHttpClient
from zelythion.models import ScanResult, ScanStatus
from zelythion.orchestrator import ScanOrchestrator
from zelythion.reporting import generate_html_report, generate_json_report
from zelythion.scope import ScopeValidator, may_change_state

TARGET = "https://example.com/"
SESSION = "s3ss10n/value+with=signs"
COOKIE = f"sid={SESSION}; theme=dark"

Handler = Callable[[httpx.Request], httpx.Response]


def _config(target: str = TARGET, **settings: object) -> ScanConfig:
    return ScanConfig.model_validate(
        {
            "target": target,
            "auth_headers": {"cookie": COOKIE},
            "requests_per_second": 50.0,
            "max_concurrency": 1,
            **settings,
        }
    )


def _scan(handler: Handler, target: str = TARGET, **settings: object) -> ScanResult:
    config = _config(target, **settings)
    return ScanOrchestrator(config, transport=httpx.MockTransport(handler)).run()


def _plain(headers: dict[str, SecretStr]) -> dict[str, str]:
    return {name: value.get_secret_value() for name, value in headers.items()}


def _html(body: str = "") -> httpx.Response:
    return httpx.Response(200, headers={"content-type": "text/html"}, text=body)


class TestParseAuthHeaders:
    def test_names_lowercased_and_values_kept(self) -> None:
        headers = parse_auth_headers(["Cookie: a=1; b=2", "Authorization:Bearer x:y"])
        assert _plain(headers) == {"cookie": "a=1; b=2", "authorization": "Bearer x:y"}

    def test_read_from_file(self, tmp_path: Path) -> None:
        path = tmp_path / "login"
        path.write_text("# staging account\n\nCookie: a=1\n  X-Api-Key: k\n", encoding="utf-8")
        assert _plain(parse_auth_headers([f"@{path}"])) == {"cookie": "a=1", "x-api-key": "k"}

    @pytest.mark.parametrize("arguments", [["sid=hidden"], ["Cookie: hidden", "cookie: hidden"]])
    def test_mistakes_reported_without_the_value(self, arguments: list[str]) -> None:
        with pytest.raises(ValueError, match="login header") as error:
            parse_auth_headers(arguments)
        assert "hidden" not in str(error.value)

    def test_missing_file(self) -> None:
        with pytest.raises(OSError, match="No such file"):
            parse_auth_headers(["@/no/such/file"])


class TestConfig:
    @pytest.mark.parametrize(
        ("name", "value"),
        [
            ("Host", "hidden"),
            ("Accept-Encoding", "hidden"),
            ("User-Agent", "hidden"),
            ("bad name", "hidden"),
            ("", "hidden"),
            ("Cookie", ""),
            ("Cookie", "hidden\r\nX-Injected: 1"),
            ("Cookie", "hidden\u00e9"),
        ],
    )
    def test_unsafe_headers_rejected_without_showing_the_value(self, name: str, value: str) -> None:
        with pytest.raises(ValidationError) as error:
            _config(auth_headers={name: value})
        assert "hidden" not in str(error.value)

    def test_value_not_in_repr(self) -> None:
        assert SESSION not in repr(_config())
        assert SESSION not in str(_config())


class TestWhereCredentialsAreSent:
    def _requests(self, target: str, *urls: str) -> dict[str, str | None]:
        sent: dict[str, str | None] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            sent[str(request.url)] = request.headers.get("cookie")
            return httpx.Response(200, headers={"set-cookie": "from-site=1; Path=/"})

        config = _config(target)
        scope = ScopeValidator().build_scope_from_target(target)
        with BoundedHttpClient(config, scope, httpx.MockTransport(handler)) as client:
            for url in urls:
                client.get(url)
        return sent

    def test_never_over_plain_http_for_an_https_target(self) -> None:
        sent = self._requests(TARGET, TARGET, "https://example.com/b", "http://example.com/")
        assert sent == {
            TARGET: COOKIE,
            "https://example.com/b": COOKIE,
            "http://example.com/": None,
        }

    def test_http_target_and_its_https_upgrade(self) -> None:
        sent = self._requests("http://example.com/", "http://example.com/", TARGET)
        assert sent == {"http://example.com/": COOKIE, TARGET: COOKIE}

    def test_not_replaced_by_the_headers_of_a_request(self) -> None:
        requests: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            requests.append(request)
            return httpx.Response(200)

        scope = ScopeValidator().build_scope_from_target(TARGET)
        with BoundedHttpClient(_config(), scope, httpx.MockTransport(handler)) as client:
            client.get(TARGET, headers={"Cookie": "sid=other", "Accept": "text/plain"})
        assert requests[0].headers.get_list("cookie") == [COOKIE]
        assert requests[0].headers.get_list("accept") == ["text/plain"]

    def test_not_sent_to_other_hosts_by_a_redirect(self) -> None:
        hosts: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            hosts.append(request.url.host)
            return httpx.Response(302, headers={"location": "https://other.example/"})

        scope = ScopeValidator().build_scope_from_target(TARGET)
        with (
            BoundedHttpClient(_config(), scope, httpx.MockTransport(handler)) as client,
            pytest.raises(RedirectOutOfScopeError),
        ):
            client.get(TARGET)
        assert hosts == ["example.com"]


class TestScrubbing:
    @pytest.mark.parametrize(
        "text",
        [
            SESSION,
            urllib.parse.quote(SESSION, safe=""),
            urllib.parse.quote(SESSION, safe="").lower(),
            COOKIE,
        ],
    )
    def test_encodings_of_a_value_removed(self, text: str) -> None:
        credentials = Credentials(TARGET, {"cookie": SecretStr(COOKIE)})
        assert credentials.scrub(f"<{text}>") == "<REDACTED>"
        assert credentials.scrub_bytes(f"<{text}>".encode()) == b"<REDACTED>"

    def test_authorization_parts_removed(self) -> None:
        basic = base64.b64encode(b"alice:correct horse").decode()
        for value, secret in [
            ("Bearer abcdefgh1234", "abcdefgh1234"),
            (f"Basic {basic}", "correct horse"),
            ("raw-token-123", "raw-token-123"),
        ]:
            credentials = Credentials(TARGET, {"authorization": SecretStr(value)})
            assert credentials.scrub(f"x {secret} y") == "x REDACTED y"

    def test_short_values_left_alone(self) -> None:
        """Removing the word "dark" from every page would break links and evidence."""
        credentials = Credentials(TARGET, {"cookie": SecretStr(COOKIE)})
        assert credentials.scrub("/dark-mode") == "/dark-mode"

    def test_anonymous_scan_changes_nothing(self) -> None:
        credentials = Credentials(TARGET, {})
        assert not credentials
        assert credentials.scrub("text") == "text"
        assert credentials.scrub_bytes(b"\xff") == b"\xff"

    def test_no_credential_reaches_any_report(self) -> None:
        quoted = urllib.parse.quote(SESSION, safe="")

        def handler(request: httpx.Request) -> httpx.Response:
            path = request.url.path
            if path == "/fail":
                raise httpx.ConnectError(f"refused {SESSION}")
            if path == "/go":
                return httpx.Response(302, headers={"location": f"/to/{quoted}/page"})
            if path == "/away":
                return httpx.Response(302, headers={"location": f"https://x.example/{quoted}"})
            return httpx.Response(
                500 if path == "/error" else 200,
                headers={
                    "content-type": "text/html",
                    "x-powered-by": f"PHP {SESSION}",
                    "server": f"nginx/1.0 {quoted}",
                    "set-cookie": f"{quoted}=1",
                },
                text=f"Fatal error: Uncaught {SESSION} on line 3"
                f'<a href="/p/{quoted}">1</a><a href="/fail">2</a><a href="/go">3</a>'
                f'<a href="/away">4</a><a href="/error">5</a>'
                f'<script src="https://cdn.example/{quoted}.js"></script>'
                f'<img src="http://img.example/{quoted}">',
            )

        result = _scan(handler)
        assert result.authenticated
        assert len(result.findings) > 10
        assert result.errors
        for report in (generate_json_report(result), generate_html_report(result), repr(result)):
            for secret in (SESSION, quoted, "s3ss10n"):
                assert secret not in report


class TestAvoidingStateChanges:
    @pytest.mark.parametrize(
        "path",
        [
            "/logout",
            "/log-out",
            "/user/sign_out",
            "/LogOff.aspx",
            "/doLogout",
            "/wp-login.php?action=logout&_wpnonce=1",
            "/users/5/delete",
            "/delete/5",
            "/deleteUser?id=5",
            "/user_delete.php?id=5",
            "/items?action=remove&id=3",
            "/%64elete/5",
            "/newsletter/unsubscribe",
        ],
    )
    def test_risky_links_recognised(self, path: str) -> None:
        assert may_change_state(f"https://example.com{path}")

    @pytest.mark.parametrize(
        "path",
        [
            "/",
            "/blog/how-to-delete-old-files",
            "/blog-outlet",
            "/catalog/outdoor",
            "/undeleted",
            "/login",
            "/orders?sort=date",
        ],
    )
    def test_ordinary_links_allowed(self, path: str) -> None:
        assert not may_change_state(f"https://example.com{path}")

    def test_not_requested_with_a_login(self) -> None:
        requested: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            requested.append(request.url.path)
            if request.url.path == "/bye":
                return httpx.Response(302, headers={"location": "/logout"})
            return _html(
                '<a href="/logout">x</a><a href="/items/1/delete">x</a><a href="/bye">x</a>'
            )

        result = _scan(handler)
        assert "/logout" not in requested
        assert "/items/1/delete" not in requested
        assert any(text.startswith("2 link(s)") for text in result.coverage_limitations)

        requested.clear()
        _scan(handler, auth_headers={})
        assert {"/logout", "/items/1/delete"} <= set(requested)


class TestLoginOutcome:
    def test_accepted(self) -> None:
        result = _scan(lambda request: _html('<a href="/a">a</a>'))
        assert result.status == ScanStatus.complete
        assert result.errors == []

    @pytest.mark.parametrize(
        "refusal", [httpx.Response(401), httpx.Response(302, headers={"location": "/login?next=/"})]
    )
    def test_rejected_on_the_start_page(self, refusal: httpx.Response) -> None:
        result = _scan(lambda request: refusal if request.url.path == "/" else _html())
        assert result.status == ScanStatus.login_failed
        assert "did not accept the supplied login" in result.errors[0]

    def test_session_ending_during_the_scan(self) -> None:
        valid = [True]

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/b":
                valid[0] = False
            return _html('<a href="/a">a</a><a href="/b">b</a>') if valid[0] else _refuse()

        def _refuse() -> httpx.Response:
            return httpx.Response(401)

        result = _scan(handler)
        assert result.status == ScanStatus.login_failed

    def test_single_forbidden_page_does_not_fail_the_scan(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/admin":
                return httpx.Response(302, headers={"location": "/login"})
            return _html('<a href="/admin">a</a>')

        result = _scan(handler)
        assert result.status == ScanStatus.complete
        assert "1 page(s) asked for a login" in result.errors[0]

    def test_anonymous_scan_of_a_login_page_is_not_a_failure(self) -> None:
        result = _scan(lambda request: httpx.Response(401), auth_headers={})
        assert result.status == ScanStatus.complete
        assert not result.authenticated

    @pytest.mark.parametrize(
        ("url", "expected"),
        [("/login", True), ("/user/Sign_In.php", True), ("/", False), ("/blogin", False)],
    )
    def test_login_pages_recognised(self, url: str, expected: bool) -> None:
        assert is_login_url(f"https://example.com{url}") is expected


class TestExclusions:
    @pytest.mark.parametrize(
        ("pattern", "path", "excluded"),
        [
            ("/admin", "/admin", True),
            ("/admin", "/admin/", True),
            ("/admin", "/admin/users", True),
            ("/admin/", "/admin", True),
            ("/admin", "/administrator", False),
            ("/admin", "/%61dmin/users", True),
            ("/admin", "/x/../admin", True),
            ("/admin", "//admin", True),
            ("/reports/*", "/reports", False),
            ("/reports/*", "/reports/2026", True),
            ("*.pdf", "/files/a.pdf", True),
            ("*.pdf", "/files/a.html", False),
        ],
    )
    def test_matching(self, pattern: str, path: str, excluded: bool) -> None:
        scope = ScopeValidator().build_scope_from_target(TARGET, excluded_paths=(pattern,))
        assert (scope.exclusion_reason(f"https://example.com{path}") is not None) is excluded

    def test_never_requested_even_by_redirect(self) -> None:
        requested: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            requested.append(request.url.path)
            if request.url.path == "/go":
                return httpx.Response(302, headers={"location": "/admin/users"})
            return _html('<a href="/admin">a</a><a href="/go">b</a>')

        result = _scan(handler, auth_headers={}, exclude=("/admin",))
        assert set(requested) == {"/", "/go"}
        assert any("excluded by the configuration" in t for t in result.coverage_limitations)

    def test_excluded_target_is_a_failed_scan(self) -> None:
        result = _scan(lambda request: _html(), target="https://example.com/admin", exclude=("/*",))
        assert result.status == ScanStatus.failed
        assert "exclusion" in result.errors[0]

    def test_pattern_that_could_never_match_rejected(self) -> None:
        with pytest.raises(ValidationError, match="must start with"):
            _config(exclude=("admin",))
