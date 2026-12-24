"""
Unit tests for the scan orchestrator.

Full scans run against mock sites, from crawl to ScanResult. No network requests
are made.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

import httpx
import pytest

from zelythion import orchestrator as orchestrator_module
from zelythion.checks import ALL_CHECKS, BaseCheck
from zelythion.checks.base import OWASP_A02
from zelythion.config import ScanConfig, ScanProfile
from zelythion.http_client import HttpResponse
from zelythion.models import DetectionMethod, Finding, ScanResult, ScanStatus
from zelythion.orchestrator import ScanOrchestrator
from zelythion.reporting import generate_html_report, generate_json_report

Handler = Callable[[httpx.Request], httpx.Response]

SECURE_HEADERS = {
    "content-type": "text/html",
    "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
    "x-content-type-options": "nosniff",
    "strict-transport-security": "max-age=31536000",
    "referrer-policy": "no-referrer",
    "permissions-policy": "camera=()",
}


def _scan(
    handler: Handler,
    target: str = "https://example.com/",
    checks: list[BaseCheck] | None = None,
    **config: object,
) -> ScanResult:
    settings = ScanConfig.model_validate(
        {"target": target, "requests_per_second": 50.0, "max_concurrency": 1, **config}
    )
    return ScanOrchestrator(settings, checks, httpx.MockTransport(handler)).run()


def _html(body: str = "", **kwargs: object) -> httpx.Response:
    return httpx.Response(200, headers={"content-type": "text/html"}, text=body)


def _https_only(handler: Handler) -> Handler:
    """Wrap a handler so that port 80 redirects, as on a well configured site."""

    def wrapped(request: httpx.Request) -> httpx.Response:
        if request.url.scheme == "http":
            return httpx.Response(301, headers={"location": "https://example.com/"})
        return handler(request)

    return wrapped


@dataclass
class _FakeClock:
    now: float = 0.0

    def monotonic(self) -> float:
        return self.now


def _use_fake_clock(monkeypatch: pytest.MonkeyPatch) -> _FakeClock:
    clock = _FakeClock()
    monkeypatch.setattr(orchestrator_module, "time", clock)
    return clock


def _ids(result: ScanResult) -> set[str]:
    return {finding.check_id for finding in result.findings}


class TestFullScan:
    def test_well_configured_site_has_no_findings(self) -> None:
        result = _scan(_https_only(lambda req: httpx.Response(200, headers=SECURE_HEADERS)))
        assert result.findings == []
        assert result.errors == []
        assert result.status == ScanStatus.complete

    def test_cookie_checks_fire_through_the_real_http_client(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            headers = [*SECURE_HEADERS.items(), ("set-cookie", "sid=SECRET"), ("set-cookie", "b=2")]
            return httpx.Response(200, headers=headers)

        result = _scan(_https_only(handler))
        found = {(f.check_id, f.affected_component) for f in result.findings}
        assert found == {
            (check_id, f"Cookie: {name}")
            for check_id in ("CKI-001", "CKI-002", "CKI-003")
            for name in ("sid", "b")
        }

    def test_no_secret_reaches_any_report(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/fails":
                raise httpx.ConnectError("refused")
            return httpx.Response(
                500 if request.url.path == "/error" else 200,
                headers={
                    "content-type": "text/html",
                    "set-cookie": "sid=SUPERSECRET",
                    "x-powered-by": "PHP token=SUPERSECRET",
                },
                text="Traceback (most recent call last)"
                '<a href="/error?key=SUPERSECRET">e</a><a href="/fails?sid=SUPERSECRET">f</a>'
                '<img src="http://img.example/?token=SUPERSECRET">'
                '<script src="https://cdn.example/?token=SUPERSECRET"></script>',
            )

        result = _scan(handler, target="https://example.com/?token=SUPERSECRET")
        assert len(result.findings) > 10
        assert len(result.errors) == 1
        assert "SUPERSECRET" not in generate_json_report(result)
        assert "SUPERSECRET" not in generate_html_report(result)

    def test_stats_add_up(self) -> None:
        pages = {"/": '<a href="/a">a</a><a href="/b">b</a>', "/a": "", "/b": ""}
        result = _scan(_https_only(lambda req: _html(pages[req.url.path])))
        assert result.stats.pages_discovered == 3
        assert result.stats.total_requests == 4  # Three pages and the HTTP probe.
        # Every check on each page. The probe's redirect runs TLS-001 and TLS-002.
        assert result.stats.checks_executed == 3 * len(ALL_CHECKS) + 2


class TestFindingMerging:
    def test_site_wide_issue_reported_once_with_every_url(self) -> None:
        pages = {"/": '<a href="/a">a</a><a href="/b">b</a>', "/a": "", "/b": ""}
        result = _scan(_https_only(lambda req: _html(pages[req.url.path])))
        csp = [f for f in result.findings if f.check_id == "HDR-001"]
        assert len(csp) == 1
        assert csp[0].affected_url == "https://example.com/"
        assert csp[0].additional_urls == ["https://example.com/a", "https://example.com/b"]

    def test_different_evidence_stays_separate(self) -> None:
        bodies = {
            "/": '<a href="/a">a</a><a href="/b">b</a>',
            "/a": "Traceback (most recent call last)",
            "/b": "SQLSTATE[42S02]",
        }
        result = _scan(_https_only(lambda req: _html(bodies[req.url.path])))
        errors = [f for f in result.findings if f.check_id == "DSC-002"]
        assert len(errors) == 2


class TestPlainHttpProbe:
    def test_https_site_also_served_over_http_is_reported(self) -> None:
        result = _scan(lambda req: httpx.Response(200, headers=SECURE_HEADERS))
        assert _ids(result) == {"TLS-001", "TLS-002"}
        assert {f.affected_url for f in result.findings} == {"http://example.com/"}

    def test_closed_port_80_is_not_an_error(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.scheme == "http":
                raise httpx.ConnectError("refused")
            return httpx.Response(200, headers=SECURE_HEADERS)

        result = _scan(handler)
        assert result.findings == []
        assert result.errors == []

    def test_not_sent_for_custom_ports_or_http_targets(self) -> None:
        for target in ("https://example.com:8443/", "http://example.com/"):
            requested: list[str] = []

            def handler(request: httpx.Request, seen: list[str] = requested) -> httpx.Response:
                seen.append(str(request.url))
                return _html()

            _scan(handler, target=target)
            assert requested == [target]


class _ExplodingCheck(BaseCheck):
    check_id = "BAD-001"
    name = "Exploding check"
    description = "Always raises."
    owasp = OWASP_A02
    detection_method = DetectionMethod.manual

    def run(self, response: HttpResponse) -> list[Finding]:
        raise RuntimeError("boom")


class TestFailureHandling:
    def test_failing_check_does_not_stop_the_others(self) -> None:
        checks = [_ExplodingCheck(), *ALL_CHECKS]
        result = _scan(_https_only(lambda req: _html()), checks=checks)
        assert result.stats.checks_skipped == 1
        assert "BAD-001" in result.errors[0]
        assert "HDR-001" in _ids(result)

    def test_unreachable_target_is_a_failed_scan(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("refused")

        result = _scan(handler)
        assert result.status == ScanStatus.failed
        assert len(result.errors) == 1

    def test_blocked_target_is_a_failed_scan_not_an_exception(self) -> None:
        result = ScanOrchestrator(ScanConfig(target="http://127.0.0.1/")).run()
        assert result.status == ScanStatus.failed
        assert "loopback" in result.errors[0]
        assert result.stats.total_requests == 0

    def test_ctrl_c_keeps_partial_results(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/b":
                raise KeyboardInterrupt
            return _html('<a href="/b">b</a>')

        result = _scan(handler)
        assert result.status == ScanStatus.cancelled
        assert result.stats.pages_discovered == 1
        assert "HDR-001" in _ids(result)

    def test_deadline_stops_the_scan_but_keeps_the_fetched_page(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        clock = _use_fake_clock(monkeypatch)

        def handler(request: httpx.Request) -> httpx.Response:
            clock.now += 101
            return _html('<a href="/b">b</a>')

        result = _scan(handler, max_scan_duration=100.0)
        assert result.status == ScanStatus.timed_out
        assert result.stats.pages_discovered == 1
        assert "HDR-001" in _ids(result)

    def test_deadline_applies_while_every_link_fails(self, monkeypatch: pytest.MonkeyPatch) -> None:
        clock = _use_fake_clock(monkeypatch)

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/":
                return _html("".join(f'<a href="/{n}">x</a>' for n in range(50)))
            clock.now += 40
            raise httpx.ReadTimeout("slow")

        result = _scan(handler, max_scan_duration=100.0)
        assert result.status == ScanStatus.timed_out
        assert result.stats.total_requests == 4  # The start page and three slow links.


class TestCoverageLimitations:
    def test_stopping_at_the_page_budget_is_disclosed(self) -> None:
        links = "".join(f'<a href="/{n}">x</a>' for n in range(5))
        result = _scan(_https_only(lambda req: _html(links)), max_pages=2)
        assert any("max_pages=2; 4 discovered" in text for text in result.coverage_limitations)

    def test_stopping_at_the_request_budget_is_disclosed(self) -> None:
        links = "".join(f'<a href="/{n}">x</a>' for n in range(5))
        result = _scan(_https_only(lambda req: _html(links)), max_requests=2)
        assert any("max_requests=2; 4 discovered" in text for text in result.coverage_limitations)

    def test_active_profile_admits_it_has_no_active_checks(self) -> None:
        active = _scan(lambda req: _html(), profile=ScanProfile.active)
        passive = _scan(lambda req: _html())
        assert any("active" in text for text in active.coverage_limitations)
        assert _ids(active) == _ids(passive)


class TestRegistry:
    def test_check_ids_are_unique(self) -> None:
        ids = [check.check_id for check in ALL_CHECKS]
        assert len(ids) == len(set(ids)) == 25

    def test_metadata_complete(self) -> None:
        for check in ALL_CHECKS:
            assert check.name
            assert check.description
            assert check.owasp.edition == "2025"
