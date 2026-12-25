"""Tests for the search of the script files that pages load. All secrets are random."""

from __future__ import annotations

import random
import string
from collections.abc import Callable
from types import SimpleNamespace

import httpx
import pytest

from zelythion import orchestrator, scripts
from zelythion.checks import ALL_CHECKS
from zelythion.checks.headers import ALL_HEADER_CHECKS
from zelythion.config import ScanConfig
from zelythion.models import ScanResult, ScanStatus
from zelythion.orchestrator import ScanOrchestrator
from zelythion.page import parse_html
from zelythion.scripts import script_urls

SITE = "https://example.com"
TOKEN = "npm_" + "".join(random.Random(5).choices(string.ascii_letters + string.digits, k=36))

Answer = str | httpx.Response | Exception


class _Site:
    """A mock site that records requests. Unknown paths return 404."""

    def __init__(self, files: dict[str, Answer]) -> None:
        self.files = files
        self.paths: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.url.scheme == "http":
            raise httpx.ConnectError("port 80 is closed")
        path = request.url.raw_path.decode()
        self.paths.append(path)
        answer = self.files.get(path, httpx.Response(404))
        if isinstance(answer, Exception):
            raise answer
        if isinstance(answer, httpx.Response):
            return answer
        kind = "text/javascript" if ".js" in path else "text/html"
        return httpx.Response(200, headers={"content-type": kind}, text=answer)


def _scan(site: Callable[[httpx.Request], httpx.Response], **settings: object) -> ScanResult:
    config = ScanConfig.model_validate(
        {"target": f"{SITE}/", "requests_per_second": 50.0, "max_concurrency": 2, **settings}
    )
    return ScanOrchestrator(config, transport=httpx.MockTransport(site)).run()


def _secret_urls(result: ScanResult) -> list[str]:
    findings = [finding for finding in result.findings if finding.check_id == "SEC-001"]
    return [url for f in findings for url in (f.affected_url, *f.additional_urls)]


def _not_searched(result: ScanResult) -> list[str]:
    return [text for text in result.coverage_limitations if "not searched for secrets" in text]


class TestScriptUrls:
    @pytest.mark.parametrize(
        ("html", "expected"),
        [
            ('<script src="app.js"></script>', ["/dir/app.js"]),
            ('<script src="/load?v=1#x"></script>', ["/load?v=1"]),
            ('<base href="/static/"><script src="app.js"></script>', ["/static/app.js"]),
            ('<script src="a.js"></script><script src="./a.js"></script>', ["/dir/a.js"]),
            ('<link rel="modulepreload" href="/chunk.mjs">', ["/chunk.mjs"]),
            ('<link rel="preload" as="script" href="/chunk.js?v=2">', ["/chunk.js?v=2"]),
            ('<link rel="icon" href="/icon.png"><link rel="stylesheet" href="/a.css">', []),
            ('<img src="/a.js"><script>inline()</script>', []),
            ('<script src="data:text/javascript,1"></script>', []),
            ('<script src="http://[broken/a.js"></script>', []),
            ('<base href="data:text/html,x"><script src="/a.js"></script>', ["/a.js"]),
        ],
    )
    def test_of_a_page(self, html: str, expected: list[str]) -> None:
        urls = script_urls(parse_html(html), f"{SITE}/dir/page")
        assert urls == [SITE + path for path in expected]


class TestSearch:
    def test_secret_in_a_script_is_found_once(self) -> None:
        page = '<a href="/b">b</a><script src="/app.js"></script>'
        site = _Site({"/": page, "/b": page, "/app.js": f"const token = '{TOKEN}'"})
        result = _scan(site)
        assert result.status == ScanStatus.complete
        assert result.errors == []
        assert _secret_urls(result) == [f"{SITE}/app.js"]
        assert site.paths == ["/", "/b", "/app.js"]
        assert result.searched_scripts == [f"{SITE}/app.js"]
        assert result.stats.pages_discovered == 2
        assert _not_searched(result) == []
        assert TOKEN not in result.model_dump_json()

    def test_same_secret_in_page_and_script_is_one_finding(self) -> None:
        site = _Site({"/": f'{TOKEN}<script src="/app.js"></script>', "/app.js": TOKEN})
        assert _secret_urls(_scan(site)) == [f"{SITE}/", f"{SITE}/app.js"]

    def test_other_checks_do_not_run_on_scripts(self) -> None:
        result = _scan(_Site({"/": '<script src="/app.js"></script>', "/app.js": "1"}))
        assert len(result.findings) > 3
        assert all(
            f"{SITE}/app.js" not in (f.affected_url, *f.additional_urls) for f in result.findings
        )
        assert f"{SITE}/app.js" not in result.checked_urls

    def test_nothing_is_loaded_without_a_check_for_scripts(self) -> None:
        site = _Site({"/": '<script src="/app.js"></script>', "/app.js": TOKEN})
        config = ScanConfig(target=f"{SITE}/")
        result = ScanOrchestrator(config, ALL_HEADER_CHECKS, httpx.MockTransport(site)).run()
        assert site.paths == ["/"]
        assert _not_searched(result) == []

    def test_script_that_is_also_linked_is_loaded_once(self) -> None:
        page = '<a href="/app.js">source</a><script src="/app.js"></script>'
        site = _Site({"/": page, "/app.js": TOKEN})
        result = _scan(site)
        assert site.paths == ["/", "/app.js"]
        assert _secret_urls(result) == [f"{SITE}/app.js"]
        assert _not_searched(result) == []

    def test_end_of_a_large_script_is_searched(self) -> None:
        site = _Site({"/": '<script src="/app.js"></script>', "/app.js": "x();" * 600_000 + TOKEN})
        assert _secret_urls(_scan(site)) == [f"{SITE}/app.js"]

    @pytest.mark.parametrize("linked", [True, False])
    @pytest.mark.parametrize("kind", ["application/octet-stream", "application/ecmascript", "x/y"])
    def test_any_content_type_is_searched(self, kind: str, linked: bool) -> None:
        script = httpx.Response(200, headers={"content-type": kind}, text=TOKEN)
        page = '<a href="/app.js">a</a>' * linked + '<script src="/app.js"></script>'
        site = _Site({"/": page, "/app.js": script})
        assert _secret_urls(_scan(site)) == [f"{SITE}/app.js"]
        assert site.paths == ["/", "/app.js"]

    @pytest.mark.parametrize(
        ("page", "requests"),
        [
            ('<script src="/old.js"></script><script src="/new.js"></script>', 2),
            ('<a href="/old.js">a</a><script src="/old.js"></script>', 2),
            ('<a href="/fails.js">a</a><script src="/fails.js"></script>', 1),
            ('<script src="/a b.js"></script><script src="/a%20b.js"></script>', 1),
            (f'<script src="{SITE}/x/../c.js"></script><script src="/c.js"></script>', 1),
        ],
    )
    def test_no_file_is_requested_twice(self, page: str, requests: int) -> None:
        site = _Site(
            {
                "/": page,
                "/old.js": httpx.Response(302, headers={"location": "/new.js"}),
                "/new.js": "",
                "/fails.js": httpx.ConnectError("refused"),
            }
        )
        _scan(site)
        assert len(site.paths) == len(set(site.paths)) == 1 + requests

    def test_only_checks_for_scripts_are_known_to_the_baseline(self) -> None:
        from zelythion.baseline import _RUN_ON_SCRIPTS

        assert {c.check_id for c in ALL_CHECKS if c.runs_on_scripts} == _RUN_ON_SCRIPTS


class TestLimits:
    def _site(self, count: int, **files: Answer) -> _Site:
        scripts = {f"/{number}.js": f"{TOKEN}" for number in range(count)}
        page = "".join(f'<script src="{path}"></script>' for path in scripts)
        return _Site({"/": page, **scripts, **files})

    def test_request_budget(self) -> None:
        site = self._site(8)
        result = _scan(site, max_requests=5)
        # The probe for plain HTTP takes one of the requests.
        assert len(site.paths) == 4
        assert len(_secret_urls(result)) == 3
        assert result.urls_not_visited == 5
        assert _not_searched(result) == [
            "5 script file(s) were not searched for secrets, because the scan reached a limit or "
            "was stopped."
        ]
        assert result.status == ScanStatus.complete

    def test_pages_come_first(self) -> None:
        site = _Site(
            {"/": '<script src="/a.js"></script><a href="/b">b</a>', "/b": "", "/a.js": ""}
        )
        _scan(site, max_requests=2)
        assert site.paths == ["/", "/b"]

    def test_interrupted(self) -> None:
        site = self._site(4)

        def answer(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/2.js":
                raise KeyboardInterrupt
            return site(request)

        result = _scan(answer, max_concurrency=1)
        assert result.status == ScanStatus.cancelled
        assert len(_secret_urls(result)) == 2
        assert _not_searched(result)[0].startswith("2 script file(s)")

    def test_files_that_are_left_out_are_counted(self) -> None:
        page = "".join(
            f'<script src="{url}"></script>'
            for url in (
                "https://cdn.example/lib.js",
                "/moved.js",
                "/vendor/a.js",
                "/fails.js",
                "/large.js",
                "/ok.js",
            )
        )
        site = _Site(
            {
                "/": page,
                "/moved.js": httpx.Response(302, headers={"location": "https://cdn.example/x.js"}),
                "/fails.js": httpx.ConnectError("refused"),
                "/large.js": "x" * 5000,
                "/ok.js": TOKEN,
            }
        )
        result = _scan(site, exclude=("/vendor",), max_response_size=2000)
        assert result.errors == []
        assert _secret_urls(result) == [f"{SITE}/ok.js"]
        assert "/vendor/a.js" not in site.paths
        assert [text.split(" were")[0] for text in _not_searched(result)] == [
            "2 script file(s)",
            "1 script file(s)",
            "2 script file(s)",
        ]

    def test_scripts_can_be_excluded(self) -> None:
        site = self._site(3)
        assert _secret_urls(_scan(site, exclude=("*.js",))) == []
        assert site.paths == ["/"]

    @pytest.mark.parametrize("linked", [True, False])
    @pytest.mark.parametrize("status", [401, 403, 500, 503])
    def test_error_answers_do_not_count_as_searched(self, status: int, linked: bool) -> None:
        page = '<a href="/a.js">a</a>' * linked + '<script src="/a.js"></script>'
        result = _scan(_Site({"/": page, "/a.js": httpx.Response(status)}))
        assert result.searched_scripts == []
        assert _not_searched(result) == [
            "1 script file(s) were not searched for secrets, because they could not be loaded."
        ]

    def test_script_that_leads_to_the_login_page(self) -> None:
        login = httpx.Response(302, headers={"location": "/login"})
        site = _Site({"/": '<script src="/a.js"></script>', "/a.js": login, "/login": ""})
        result = _scan(site, auth_headers={"Cookie": "sid=0123456789"})
        assert result.searched_scripts == []
        assert len(_not_searched(result)) == 1
        assert result.status == ScanStatus.complete
        assert result.errors[0].startswith("1 script file(s) asked for a login.")

    def test_session_that_ends_while_scripts_are_loaded(self) -> None:
        site = _Site({"/": '<script src="/a.js"></script>'})

        def answer(request: httpx.Request) -> httpx.Response:
            return httpx.Response(401) if "/a.js" in site.paths else site(request)

        site.files["/a.js"] = httpx.Response(401)
        result = _scan(answer, auth_headers={"Cookie": "sid=0123456789"})
        assert result.status == ScanStatus.login_failed

    def test_too_large_to_be_searched_completely(self) -> None:
        site = _Site({"/": '<script src="/a.js"></script>', "/a.js": "x" * 5_000_001})
        result = _scan(site)
        assert result.searched_scripts == []
        assert "too large" in " ".join(result.coverage_limitations)

    def test_scripts_that_look_the_same_in_reports(self) -> None:
        page = '<script src="/a.js?key=1"></script><script src="/a.js?key=2"></script>'
        site = _Site({"/": page, "/a.js?key=1": httpx.Response(503), "/a.js?key=2": ""})
        assert _scan(site).searched_scripts == []

    def test_one_file_on_another_host_is_counted_once(self) -> None:
        hosts = ("cdn.example", "CDN.example", "cdn.example:443")
        page = "".join(f'<script src="https://{host}/x.js"></script>' for host in hosts)
        assert _not_searched(_scan(_Site({"/": page})))[0].startswith("1 script file(s)")

    def test_redirect_to_an_excluded_path(self) -> None:
        moved = httpx.Response(302, headers={"location": "/private/a.js"})
        site = _Site({"/": '<script src="/a.js"></script>', "/a.js": moved})
        assert "are excluded" in _not_searched(_scan(site, exclude=("/private",)))[0]

    def test_address_that_is_too_long(self) -> None:
        result = _scan(_Site({"/": f'<script src="/{"a" * 5000}.js"></script>'}))
        assert _not_searched(result)[0].startswith("1 script file(s)")

    def test_number_of_addresses(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(scripts, "_MAX_TRACKED_URLS", 3)
        site = self._site(5)
        site.files["/"] = '<script src="//cdn.example/x.js"></script>' * 9 + str(site.files["/"])
        result = _scan(site)
        assert site.paths == ["/", "/0.js", "/1.js", "/2.js"]
        assert result.urls_not_visited == 2

    def test_time_limit(self, monkeypatch: pytest.MonkeyPatch) -> None:
        clock = [0.0]
        monkeypatch.setattr(orchestrator, "time", SimpleNamespace(monotonic=lambda: clock[0]))
        site = self._site(4)

        def answer(request: httpx.Request) -> httpx.Response:
            clock[0] += 6.0 * (request.url.path != "/")
            return site(request)

        result = _scan(answer, max_scan_duration=10.0, target="https://example.com:8443/")
        assert result.status == ScanStatus.timed_out
        assert site.paths == ["/", "/0.js", "/1.js"]
        assert len(_secret_urls(result)) == 2
        assert _not_searched(result)[0].startswith("2 script file(s)")
