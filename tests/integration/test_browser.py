"""
Tests for page rendering, with a real headless browser.

The sites are mock transports: the browser gets everything through the scanner's
HTTP client, so no test needs a network. Skipped if no browser is installed, except
in CI, where that would hide a broken setup.
"""

from __future__ import annotations

import asyncio
import gc
import json
import os
import random
import socket
import string
import threading
import time
from pathlib import Path
from typing import Any

import httpx
import pytest

from zelythion import browser
from zelythion.browser import BrowserRenderer
from zelythion.config import ScanConfig
from zelythion.errors import RenderError
from zelythion.http_client import BoundedHttpClient
from zelythion.models import ScanResult, ScanStatus
from zelythion.orchestrator import ScanOrchestrator
from zelythion.scope import ScopeValidator

TARGET = "https://app.example/"


@pytest.fixture(scope="module", autouse=True)
def _require_browser() -> None:
    try:
        with _renderer(_Site({})):
            pass
    except RenderError as exc:
        if os.environ.get("CI"):
            pytest.fail(str(exc))
        pytest.skip(str(exc))


class _Site:
    """A mock site that records requests. Unknown paths return 404."""

    def __init__(self, pages: dict[str, str | httpx.Response]) -> None:
        self.pages = pages
        self.requests: list[httpx.Request] = []
        self.request_threads: set[bool] = set()
        """Whether requests for scripts and data came from daemon threads."""

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.url.scheme == "http":
            raise httpx.ConnectError("port 80 is closed")
        self.requests.append(request)
        if request.url.path.startswith("/api"):
            self.request_threads.add(threading.current_thread().daemon)
        page = self.pages.get(request.url.path)
        if page is None:
            return httpx.Response(404)
        if isinstance(page, httpx.Response):
            return page
        kind = "text/javascript" if request.url.path.endswith(".js") else "text/html"
        return httpx.Response(200, headers={"content-type": kind}, text=page)

    @property
    def paths(self) -> list[str]:
        return [request.url.path for request in self.requests]


def _config(**settings: object) -> ScanConfig:
    return ScanConfig.model_validate(
        {"target": TARGET, "render": True, "requests_per_second": 50.0, "timeout": 5, **settings}
    )


def _renderer(site: _Site) -> BrowserRenderer:
    scope = ScopeValidator().build_scope_from_target(TARGET)
    config = _config()
    return BrowserRenderer(config, BoundedHttpClient(config, scope, httpx.MockTransport(site)))


def _scan(site: _Site, **settings: object) -> ScanResult:
    return ScanOrchestrator(_config(**settings), transport=httpx.MockTransport(site)).run()


def _script(code: str) -> str:
    return f"<body><div id=root></div><script>{code}</script></body>"


APP = """
fetch("/api/menu").then(r => r.json()).then(items => {
  for (const path of items) {
    const link = document.createElement("a");
    link.href = path;
    document.getElementById("root").append(link);
  }
});
"""


class TestSinglePageApplications:
    def _site(self) -> _Site:
        shell = '<div id="root"></div><script src="/app.js"></script>'
        menu = httpx.Response(200, json=["/orders", "/profile"])
        return _Site(
            {"/": shell, "/orders": shell, "/profile": shell, "/app.js": APP, "/api/menu": menu}
        )

    def test_pages_linked_by_scripts_are_found(self) -> None:
        result = _scan(self._site())
        assert result.status == ScanStatus.complete
        assert result.errors == []
        assert result.rendered
        assert result.stats.pages_discovered == 3

    def test_not_found_without_rendering(self) -> None:
        site = self._site()
        result = _scan(site, render=False)
        assert result.stats.pages_discovered == 1
        assert site.paths == ["/", "/app.js"]  # Searched for secrets, but not run.

    def test_secrets_in_scripts_that_scripts_load(self) -> None:
        token = "npm_" + "".join(random.Random(5).choices(string.ascii_letters, k=36))
        site = _Site(
            {
                "/": '<script type="module" src="/app.js"></script>',
                "/app.js": 'import("/chunk.js"); import("https://cdn.example/lib.js")',
                "/chunk.js": f"window.token = '{token}'",
            }
        )
        result = _scan(site)
        findings = [finding for finding in result.findings if finding.check_id == "SEC-001"]
        assert [finding.affected_url for finding in findings] == [f"{TARGET}chunk.js"]
        assert sorted(site.paths) == ["/", "/app.js", "/chunk.js"]
        assert any(
            text.startswith("1 script file(s)") and "outside the scan scope" in text
            for text in result.coverage_limitations
        )

    def test_script_that_was_still_loading_is_requested_once(self) -> None:
        class SlowSite(_Site):
            def __call__(self, request: httpx.Request) -> httpx.Response:
                response = super().__call__(request)
                if request.url.path == "/slow.js":
                    time.sleep(2.5)
                return response

        site = SlowSite({"/": '<script async src="/slow.js"></script>', "/slow.js": "1"})
        result = _scan(site, timeout=1)
        assert site.paths == ["/", "/slow.js"]
        assert result.searched_scripts == [f"{TARGET}slow.js"]

    def test_pages_and_shared_scripts_are_fetched_once(self) -> None:
        site = self._site()
        _scan(site)
        assert site.paths.count("/") == 1
        assert site.paths.count("/app.js") == 1

    def test_script_cache_is_bounded(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(browser, "_MAX_CACHED_SCRIPT_BYTES", 0)
        site = self._site()
        assert _scan(site).stats.pages_discovered == 3
        assert site.paths.count("/app.js") > 1

    def test_script_that_failed_is_requested_again(self) -> None:
        class Flaky(_Site):
            def __call__(self, request: httpx.Request) -> httpx.Response:
                response = super().__call__(request)
                return httpx.Response(503) if self.paths == ["/", "/app.js"] else response

        shell = '<a href="/orders">x</a><div id="root"></div><script src="/app.js"></script>'
        site = Flaky({**self._site().pages, "/": shell})
        assert _scan(site).stats.pages_discovered == 3

    def test_app_served_with_status_404(self) -> None:
        """Static hosts answer every path that only the app knows like this."""
        site = self._site()
        site.pages["/"] = '<a href="/deep">x</a>'
        site.pages["/deep"] = httpx.Response(
            404, headers={"content-type": "text/html"}, text=str(site.pages["/orders"])
        )
        assert _scan(site).stats.pages_discovered == 4

    def test_rate_limit_does_not_cut_pages_off(self) -> None:
        """The pages need 30 requests, which take three times as long as the time limit."""
        code = """
        (async () => {
          for (let i = 0; i < 10; i++) await fetch(`/api${location.pathname}/${i}`);
          document.getElementById("root").innerHTML = `<a href="/found${location.pathname}">x</a>`;
        })();
        """
        names = ["/a", "/b", "/c"]
        site = _Site({"/": "".join(f'<a href="{name}">x</a>' for name in names)})
        site.pages.update({name: _script(code) for name in names})
        site.pages.update({f"/found{name}": "x" for name in names})
        result = _scan(site, timeout=1, requests_per_second=10.0, max_concurrency=3)
        assert result.stats.pages_discovered == 7
        assert not any("still loading" in text for text in result.coverage_limitations)

    def test_slow_scripts_are_waited_for(self) -> None:
        """A busy page makes no requests either, but it is not finished."""
        busy = "const start = Date.now(); while (Date.now() - start < 900);"
        site = self._site()
        site.pages["/app.js"] = busy + APP
        assert _scan(site).stats.pages_discovered == 3

    def test_links_in_shadow_dom_and_client_side_navigation(self) -> None:
        site = _Site(
            {
                "/": _script(
                    'const s = document.getElementById("root").attachShadow({mode: "open"});'
                    "s.innerHTML = '<a href=\"/shadow\">x</a>';"
                    'history.pushState(null, "", "/pushed"); setTimeout(() => location = "/went");'
                    'const n = document.createElement("link"); n.rel = "next"; n.href = "/next";'
                    "document.head.append(n);"
                ),
                "/next": "n",
                "/shadow": "a",
                "/pushed": "b",
                "/went": "c",
            }
        )
        assert _scan(site).stats.pages_discovered == 5

    def test_checks_see_resources_added_by_scripts(self) -> None:
        code = (
            'const s = document.createElement("script"); s.src = "https://cdn.example/lib.js";'
            "document.body.append(s);"
        )
        site = _Site({"/": _script(code)})
        result = _scan(site)
        assert "SRI-001" in {finding.check_id for finding in result.findings}
        assert "cdn.example" not in {request.url.host for request in site.requests}
        assert any("were blocked or failed" in text for text in result.coverage_limitations)


class TestRequestsStayUnderControl:
    def test_only_get_requests_in_scope_are_sent(self) -> None:
        code = """
        fetch("/api/ok", {headers: {"X-Requested-With": "app", "X-Other": "1"}});
        for (const method of ["POST", "PUT", "DELETE"]) fetch("/api/data", {method});
        navigator.sendBeacon("/api/beacon", "x");
        fetch("https://other.example/api"); fetch("https://app.example:8443/");
        fetch("http://169.254.169.254/latest/meta-data/", {mode: "no-cors"});
        const form = document.createElement("form");
        form.method = "POST"; form.action = "/api/form"; document.body.append(form); form.submit();
        document.getElementById("root").innerHTML =
          '<img src="/a.png"><iframe src="/frame"></iframe><link rel="stylesheet" href="/a.css">';
        """
        site = _Site({"/": _script(code), "/api/ok": "{}"})
        _scan(site)
        assert sorted(site.paths) == ["/", "/api/ok"]
        assert {request.method for request in site.requests} == {"GET"}
        api = next(r for r in site.requests if r.url.path == "/api/ok")
        assert site.request_threads == {True}  # A server that hangs cannot delay the exit.
        assert api.headers["x-requested-with"] == "app"
        assert "x-other" not in api.headers
        assert "Zelythion" in api.headers["user-agent"]

    def test_request_budget_includes_requests_made_by_pages(self) -> None:
        code = "for (let i = 0; i < 50; i++) fetch(`/api/${i}`);"
        site = _Site({"/": _script(code)})
        result = _scan(site, max_requests=10)
        assert len(site.requests) <= 10
        assert result.stats.total_requests <= 10

    def test_requests_of_one_page_are_limited(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(browser, "_MAX_REQUESTS_PER_PAGE", 5)
        code = "for (let i = 0; i < 50; i++) fetch(`/api/${i}`);"
        site = _Site({"/": _script(code)})
        _scan(site)
        assert len(site.requests) == 1 + 5

    @pytest.mark.parametrize("channel", browser._BROWSER_CHANNELS)
    def test_page_has_no_network_access(
        self, channel: str | None, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """
        Covers traffic that request interception does not see, and hostname lookups.

        Browsers differ in the flags they obey, so each installed one is tested.
        """
        monkeypatch.setattr(browser, "_BROWSER_CHANNELS", (channel,))
        # Local addresses must be covered without the help of Playwright's defaults.
        monkeypatch.setenv("PLAYWRIGHT_DISABLE_FORCED_CHROMIUM_PROXIED_LOOPBACK", "1")
        try:
            with _renderer(_Site({})):
                pass
        except RenderError as exc:
            if browser._NOT_FOUND not in str(exc):
                raise
            pytest.skip(f"browser {channel or 'chromium'} is not installed")
        log = tmp_path / "network.json"
        arguments = (*browser._BROWSER_ARGUMENTS, f"--log-net-log={log}")
        monkeypatch.setattr(browser, "_BROWSER_ARGUMENTS", arguments)
        contacts: list[str] = []
        with (
            _canary(socket.SOCK_STREAM, contacts) as tcp,
            _canary(socket.SOCK_DGRAM, contacts) as udp,
        ):
            code = f"""
            const attempts = [
              () => new WebSocket("ws://127.0.0.1:{tcp}/"),
              () => fetch("http://127.0.0.1:{tcp}/", {{mode: "no-cors"}}),
              () => new EventSource("http://127.0.0.1:{tcp}/"),
              () => window.open("http://127.0.0.1:{tcp}/"),
              () => {{
                const link = document.createElement("link");
                link.rel = "preconnect"; link.href = "http://127.0.0.1:{tcp}";
                document.head.append(link);
              }},
              () => {{
                const peer = new RTCPeerConnection({{iceServers: [
                  {{urls: "stun:127.0.0.1:{udp}"}},
                  {{urls: "turn:127.0.0.1:{tcp}?transport=tcp", username: "a", credential: "b"}},
                ]}});
                peer.createDataChannel("x");
                peer.createOffer().then(offer => peer.setLocalDescription(offer));
              }},
              () => new Worker(URL.createObjectURL(new Blob(
                ['new WebSocket("ws://127.0.0.1:{tcp}/")']))),
              () => {{
                const rules = document.createElement("script");
                rules.type = "speculationrules";
                rules.textContent = JSON.stringify({{prefetch: [{{
                  source: "list", urls: ["https://secret.app.example/"], eagerness: "immediate",
                }}]}});
                document.head.append(rules);
              }},
            ];
            for (const attempt of attempts) try {{ attempt(); }} catch (error) {{}}
            fetch("/api/slow");  // Keeps the page open for a moment.
            """
            site = _Site({"/": _script(code), "/api/slow": "{}"})
            result = _scan(site, requests_per_second=1.0)
        assert "/api/slow" in site.paths
        assert result.stats.pages_discovered == 1
        assert contacts == []
        assert all("~notfound" in host for host in _hostname_lookups(log))


class TestHostilePages:
    def test_endless_loop_does_not_stop_the_scan(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(browser, "_GRACE_SECONDS", 1.0)
        good = _script('document.getElementById("root").innerHTML = "<a href=/found>x</a>";')
        site = _Site(
            {
                "/": '<a href="/loop">a</a><a href="/good">b</a>',
                "/loop": _script("while (true) {}"),
                "/good": good,
                "/found": "x",
            }
        )
        result = _scan(site, timeout=1, max_concurrency=1)
        assert result.status == ScanStatus.complete
        assert result.stats.pages_discovered == 4
        assert len(result.errors) == 1
        assert "/loop" in result.errors[0]

    def test_endless_loop_does_not_affect_pages_beside_it(self) -> None:
        good = _script('document.getElementById("root").innerHTML = "<a href=/found>x</a>";')
        site = _Site(
            {
                "/": '<a href="/loop">a</a><a href="/good">b</a>',
                "/loop": _script("while (true) {}"),
                "/good": good,
                "/found": "x",
            }
        )
        result = _scan(site, timeout=2, max_concurrency=2)
        assert result.stats.pages_discovered == 4
        assert len(result.errors) == 1

    def test_queued_requests_are_dropped_when_time_is_up(self) -> None:
        class Slow(_Site):
            def __call__(self, request: httpx.Request) -> httpx.Response:
                if request.url.path.startswith("/api"):
                    time.sleep(0.3)
                return super().__call__(request)

        code = "for (let i = 0; i < 60; i++) fetch(`/api/${i}`);"
        site = Slow({"/": '<a href="/next">x</a>' + _script(code), "/next": "x"})
        result = _scan(site, timeout=1, max_concurrency=1)
        assert result.stats.pages_discovered == 2
        assert any("1 page(s) were still loading" in t for t in result.coverage_limitations)
        later = site.paths[site.paths.index("/next") + 1 :]
        assert len(later) <= 1  # One may have been on its way.

    def test_page_that_never_rests_is_read_when_its_time_is_up(self) -> None:
        code = """
        document.getElementById("root").innerHTML = '<a href="/found">x</a>';
        setInterval(() => fetch("/api/poll"), 100);
        """
        site = _Site({"/": _script(code), "/found": "x"})
        result = _scan(site, timeout=1)
        assert result.stats.pages_discovered == 2
        assert result.errors == []
        assert any("1 page(s) were still loading" in t for t in result.coverage_limitations)

    def test_scan_deadline_applies_to_loading_pages(self) -> None:
        site = _Site({"/": _script('setInterval(() => fetch("/api/poll"), 100);')})
        started = time.monotonic()
        result = _scan(site, timeout=60, max_scan_duration=10.0)
        assert result.status == ScanStatus.timed_out
        assert time.monotonic() - started < 20

    @pytest.mark.parametrize("code", ['location = "about:blank";', "history.back();"])
    def test_page_that_removes_itself_is_reported(self, code: str) -> None:
        site = _Site({"/": '<a href="/served">x</a>' + _script(code), "/served": "x"})
        result = _scan(site)
        assert result.stats.pages_discovered == 2
        assert "replaced the page with about:blank" in result.errors[0]

    def test_reload_loop_and_dialogs(self) -> None:
        site = _Site({"/": _script('alert(1); confirm("x"); location.reload();')})
        result = _scan(site)
        assert result.status == ScanStatus.complete
        assert site.paths == ["/"]


class TestLogin:
    HEADERS = {"authorization": "Bearer abcdefgh12345678"}

    def test_requests_made_by_pages_carry_the_login(self) -> None:
        site = _Site({"/": _script('fetch("/api/me"); fetch("/api/logout");'), "/api/me": "{}"})
        _scan(site, auth_headers=self.HEADERS)
        assert sorted(site.paths) == ["/", "/api/me"]  # Logging out is not requested.
        assert {request.headers["authorization"] for request in site.requests} == {
            self.HEADERS["authorization"]
        }

    @pytest.mark.parametrize(
        "code", ['location = "/login";', 'history.replaceState(null, "", "/login?next=/");']
    )
    def test_script_that_leads_to_the_login_page_means_failure(self, code: str) -> None:
        site = _Site({"/": _script(code), "/login": "<form></form>"})
        assert _scan(site, auth_headers=self.HEADERS).status == ScanStatus.login_failed
        assert _scan(site).status == ScanStatus.complete

    def test_script_that_leaves_the_login_page_does_not_hide_the_failure(self) -> None:
        login = _script('history.replaceState(null, "", "/welcome");')
        redirect = httpx.Response(302, headers={"location": "/login"})
        site = _Site({"/": redirect, "/login": login, "/welcome": "x"})
        assert _scan(site, auth_headers=self.HEADERS).status == ScanStatus.login_failed

    def test_start_page_that_cannot_be_checked_again_is_reported(self) -> None:
        """The start page is loaded once more when another page asks for a login."""

        class Changing(_Site):
            def __call__(self, request: httpx.Request) -> httpx.Response:
                response = super().__call__(request)
                if request.url.path == "/login":
                    self.pages["/"] = _script('location = "about:blank";')
                return response

        redirect = httpx.Response(302, headers={"location": "/login"})
        site = Changing({"/": '<a href="/private">x</a>', "/private": redirect, "/login": "x"})
        result = _scan(site, auth_headers=self.HEADERS)
        assert site.paths.count("/") == 2
        assert any("replaced the page with about:blank" in error for error in result.errors)


class TestRenderer:
    def test_missing_browser_fails_the_scan_with_a_hint(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.setenv("PLAYWRIGHT_BROWSERS_PATH", str(tmp_path))
        monkeypatch.setattr(browser, "_BROWSER_CHANNELS", (None,))
        result = _scan(_Site({"/": "x"}))
        assert result.status == ScanStatus.failed
        assert "playwright install" in result.errors[0]

    def test_browser_that_crashed_is_replaced(self) -> None:
        site = _Site({"/": _script('document.body.innerHTML = "<a href=/x>x</a>";')})
        scope = ScopeValidator().build_scope_from_target(TARGET)
        config = _config()
        with (
            BoundedHttpClient(config, scope, httpx.MockTransport(site)) as client,
            BrowserRenderer(config, client) as renderer,
        ):
            assert renderer._browser is not None
            renderer._run(renderer._browser.close(), 10)
            response = client.get(TARGET)
            assert renderer.render([response]) == {}
        assert f"{TARGET}x" in response.page.links

    def test_errors_of_abandoned_calls_are_not_printed(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        async def abandon() -> None:
            asyncio.get_running_loop().create_future().set_exception(RuntimeError("page closed"))

        with _renderer(_Site({})) as renderer:
            renderer._run(abandon(), 5)
            gc.collect()
        assert [record for record in caplog.records if record.name == "asyncio"] == []

    def test_browser_that_is_slow_to_open_pages(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from playwright.async_api import Browser, BrowserContext

        new_context = Browser.new_context

        async def slow(self: Browser, **options: Any) -> BrowserContext:
            await asyncio.sleep(3)
            return await new_context(self, **options)

        monkeypatch.setattr(browser, "_GRACE_SECONDS", 2.0)
        monkeypatch.setattr(Browser, "new_context", slow)
        assert _scan(_Site({"/": "x"})).errors == []

    def test_page_that_cannot_be_closed_restarts_the_browser(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from playwright.async_api import BrowserContext

        async def hang(self: BrowserContext) -> None:
            await asyncio.sleep(60)

        monkeypatch.setattr(browser, "_GRACE_SECONDS", 2.0)
        site = _Site({"/": _script('document.body.innerHTML = "<a href=/x>x</a>";'), "/x": "y"})
        scope = ScopeValidator().build_scope_from_target(TARGET)
        config = _config()
        with (
            BoundedHttpClient(config, scope, httpx.MockTransport(site)) as client,
            BrowserRenderer(config, client) as renderer,
        ):
            first = renderer._browser
            assert first is not None
            with monkeypatch.context() as patch:
                patch.setattr(BrowserContext, "close", hang)
                assert renderer.render([client.get(TARGET)]) == {}
            assert not first.is_connected()
            assert renderer.render([client.get(f"{TARGET}x")]) == {}
            assert renderer._browser is not first


def _hostname_lookups(log: Path) -> list[str]:
    """Return the hosts that the browser tried to resolve, from its network log."""
    entries = json.loads(log.read_text())
    lookup = entries["constants"]["logEventTypes"]["HOST_RESOLVER_MANAGER_REQUEST"]
    params = [entry.get("params", {}) for entry in entries["events"] if entry["type"] == lookup]
    return [str(values["host"]) for values in params if "host" in values]


class _canary:  # noqa: N801  (used like a function)
    """A loopback server that notes every contact."""

    def __init__(self, kind: socket.SocketKind, contacts: list[str]) -> None:
        self._socket = socket.socket(socket.AF_INET, kind)
        self._contacts = contacts

    def __enter__(self) -> int:
        self._socket.bind(("127.0.0.1", 0))
        if self._socket.type == socket.SOCK_STREAM:
            self._socket.listen()
        threading.Thread(target=self._watch, daemon=True).start()
        return int(self._socket.getsockname()[1])

    def __exit__(self, *_: object) -> None:
        self._socket.close()

    def _watch(self) -> None:
        try:
            while True:
                if self._socket.type == socket.SOCK_STREAM:
                    self._socket.accept()[0].close()
                    self._contacts.append("tcp")
                else:
                    self._socket.recvfrom(100)
                    self._contacts.append("udp")
        except OSError:
            pass  # Closed.
