"""Tests for the comparison of a scan with an earlier one. No network requests are made."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from zelythion import cli
from zelythion.baseline import Baseline
from zelythion.config import ScanConfig
from zelythion.models import Confidence, Evidence, Finding, ScanResult, ScanStats, Severity
from zelythion.models import DetectionMethod as Method
from zelythion.orchestrator import ScanOrchestrator
from zelythion.reporting import generate_html_report, generate_json_report

TARGET = "https://example.com/"
A, B = f"{TARGET}a", f"{TARGET}b"


def _finding(
    *urls: str,
    check_id: str = "DSC-001",
    severity: Severity = Severity.high,
    component: str = "Directory listing",
    title: str = "Directory listing exposed",
    observed: str = "x",
) -> Finding:
    return Finding(
        check_id=check_id,
        title=title,
        description="d",
        severity=severity,
        confidence=Confidence.confirmed,
        detection_method=Method.passive_body,
        affected_url=urls[0],
        additional_urls=list(urls[1:]),
        affected_component=component,
        evidence=Evidence(summary="s", observed_value=observed),
        remediation="r",
        scanner_version="0",
    )


def _result(*findings: Finding, **fields: object) -> ScanResult:
    values: dict[str, object] = {
        "scanner_version": "0",
        "target": TARGET,
        "scan_profile": "passive",
        "started_at": datetime(2026, 1, 2, 3, 4, tzinfo=UTC),
        "findings": list(findings),
        "stats": ScanStats(pages_discovered=1),
    }
    return ScanResult.model_validate(values | fields)


def _compare(tmp_path: Path, old: ScanResult, new: ScanResult) -> ScanResult:
    path = tmp_path / "baseline.json"
    path.write_text(generate_json_report(old), encoding="utf-8")
    return Baseline.load(path, new.target).compare(new)


class TestNewAndKnown:
    @pytest.mark.parametrize(
        ("old", "new", "new_urls"),
        [
            (_finding(A), _finding(A), None),
            (_finding(A, B), _finding(B), None),
            (_finding(A), _finding(A, observed="changed"), None),
            (_finding(A), _finding(A, severity=Severity.low), None),
            (_finding(A), _finding(B), [B]),
            (_finding(A), _finding(A, B), [B]),
            (_finding(A, severity=Severity.low), _finding(A), [A]),
            (_finding(A), _finding(A, component="Cookie: id"), [A]),
            (_finding(A), _finding(A, check_id="DSC-002"), [A]),
            (_finding(A, check_id="DSC-002"), _finding(A, check_id="DSC-002"), None),
            (_finding(A, check_id="DSC-002"), _finding(A, check_id="DSC-002", observed="y"), [A]),
            (_finding(f"{A}?token=abc&q=1"), _finding(f"{A}?token=def&q=1"), None),
        ],
    )
    def test_finding(
        self, tmp_path: Path, old: Finding, new: Finding, new_urls: list[str] | None
    ) -> None:
        result = _compare(tmp_path, _result(old), _result(new))
        assert result.baseline is not None
        assert result.baseline.new_urls.get(new.id) == new_urls
        assert result.is_new(new) == (new_urls is not None)

    @pytest.mark.parametrize(
        ("check_id", "severity", "https_page", "is_new"),
        [
            ("TLS-001", Severity.high, None, False),
            ("TLS-003", Severity.high, None, True),
            ("TLS-001", Severity.low, None, True),
            ("TLS-001", Severity.high, "old", True),
            ("TLS-001", Severity.high, "new", True),
            ("TLS-001", Severity.high, "target", True),
        ],
    )
    def test_site_without_https(
        self,
        tmp_path: Path,
        check_id: str,
        severity: Severity,
        https_page: str | None,
        is_new: bool,
    ) -> None:
        old_page, gone_page, new_page = (f"http://example.com/{name}" for name in "abc")
        target = TARGET if https_page == "target" else "http://example.com/"
        old = _finding(old_page, gone_page, check_id=check_id, severity=severity)
        new = _finding(old_page, new_page, check_id=check_id)
        secure = [_finding(A)]
        result = _compare(
            tmp_path,
            _result(old, *secure * (https_page == "old"), target=target),
            _result(new, target=target, checked_urls=[gone_page, *[A] * (https_page == "new")]),
        )
        assert result.is_new(new) == is_new
        assert result.baseline is not None
        # The page that is gone does not mean that the site has HTTPS now.
        resolved = [old.check_id for old in result.baseline.resolved]
        assert (check_id in resolved) == (check_id == "TLS-003" or https_page is not None)

    def test_same_problem_with_several_severities(self, tmp_path: Path) -> None:
        old = _result(_finding(A, severity=Severity.low), _finding(A, observed="y"))
        result = _compare(tmp_path, old, _result(_finding(A)))
        assert result.baseline is not None
        assert result.baseline.new_urls == {}


class TestGone:
    def _gone(
        self, tmp_path: Path, old: ScanResult, new: ScanResult
    ) -> tuple[list[tuple[str | None, list[str]]], int]:
        comparison = _compare(tmp_path, old, new).baseline
        assert comparison is not None
        gone = [(f.affected_component, f.urls) for f in comparison.resolved]
        return gone, comparison.unchecked

    def test_only_from_pages_that_were_checked(self, tmp_path: Path) -> None:
        old = _result(_finding(A, B), _finding(A, component="Cookie: a"))
        gone = [("Cookie: a", [A]), ("Directory listing", [A])]
        assert self._gone(tmp_path, old, _result(checked_urls=[A])) == (gone, 1)
        assert self._gone(tmp_path, old, _result()) == ([], 2)

    def test_from_some_pages(self, tmp_path: Path) -> None:
        new = _result(_finding(B), checked_urls=[A, B])
        expected = [("Directory listing", [A])], 0
        assert self._gone(tmp_path, _result(_finding(A, B)), new) == expected
        # Fixed on one page, new on another.
        assert self._gone(tmp_path, _result(_finding(A)), new) == expected

    def test_script_was_only_checked_for_secrets(self, tmp_path: Path) -> None:
        old = _result(_finding(A, check_id="SEC-001", component="key"), _finding(A))
        new = _result(searched_scripts=[A])
        assert self._gone(tmp_path, old, new) == ([("key", [A])], 1)

    def test_one_entry_per_problem_with_its_worst_severity(self, tmp_path: Path) -> None:
        old = _result(_finding(A, severity=Severity.low), _finding(A, B, observed="y"))
        comparison = _compare(tmp_path, old, _result(checked_urls=[A, B])).baseline
        assert comparison is not None
        assert [(f.severity, f.urls) for f in comparison.resolved] == [(Severity.high, [A, B])]

    @pytest.mark.parametrize(
        ("old", "new"),
        [({}, {"timed_out": True}), ({"rendered": True}, {}), ({"authenticated": True}, {})],
    )
    def test_scan_that_saw_less_cannot_tell(
        self, tmp_path: Path, old: dict[str, object], new: dict[str, object]
    ) -> None:
        baseline = _result(_finding(A), **old)
        assert self._gone(tmp_path, baseline, _result(checked_urls=[A], **new)) == ([], 1)


class TestCaveats:
    @pytest.mark.parametrize(
        ("old", "text"),
        [
            ({}, None),
            ({"cancelled": True}, "baseline scan was incomplete"),
            ({"authenticated": True}, "different settings"),
            ({"rendered": True}, "different settings"),
        ],
    )
    def test_comparison_that_may_mislead_says_so(
        self, tmp_path: Path, old: dict[str, object], text: str | None
    ) -> None:
        limitations = _compare(tmp_path, _result(**old), _result()).coverage_limitations
        assert len(limitations) == (0 if text is None else 1)
        assert text is None or text in limitations[0]


class TestLoading:
    @pytest.mark.parametrize(
        ("changes", "message"),
        [
            (None, "not a JSON report"),
            ({"findings": "x"}, "not a JSON report"),
            ({"findings": [{"check_id": "\x1b[1m"}]}, "not a JSON report"),
            ({"schema_version": "2.0"}, "unsupported schema version 2.0"),
            ({"target": "https://other.example/"}, "another site"),
            ({"target": "https://example.com:8443/"}, "another site"),
        ],
    )
    def test_unusable_file_rejected(
        self, tmp_path: Path, changes: dict[str, object] | None, message: str
    ) -> None:
        path = tmp_path / "baseline.json"
        report = json.loads(generate_json_report(_result()))
        path.write_text("{" if changes is None else json.dumps(report | changes))
        with pytest.raises(ValueError, match=message):
            Baseline.load(path, TARGET)

    def test_older_reports_and_other_paths_accepted(self, tmp_path: Path) -> None:
        report = json.loads(generate_json_report(_result(_finding(A))))
        for field in ("baseline", "rendered", "authenticated"):
            del report[field]
        report |= {"schema_version": "1.2", "target": "http://example.com/start"}
        path = tmp_path / "baseline.json"
        path.write_text(json.dumps(report))
        assert len(Baseline.load(path, TARGET).findings) == 1


class TestReports:
    def test_json(self, tmp_path: Path) -> None:
        known, new = _finding(A), _finding(B, component="other")
        old = _result(known, _finding(A, component="gone"))
        report = json.loads(
            generate_json_report(_compare(tmp_path, old, _result(known, new, checked_urls=[A, B])))
        )
        assert report["baseline"]["scan_id"] == old.scan_id
        assert report["baseline"]["started_at"] == "2026-01-02T03:04:00Z"
        assert report["baseline"]["new_findings"] == report["baseline"]["known_findings"] == 1
        assert [f["affected_component"] for f in report["baseline"]["resolved"]] == ["gone"]
        novelty = {f["affected_url"]: (f["is_new"], f["new_urls"]) for f in report["findings"]}
        assert novelty == {A: (False, []), B: (True, [B])}

    def test_json_without_baseline(self) -> None:
        report = json.loads(generate_json_report(_result(_finding(A))))
        assert report["baseline"] is None
        assert report["findings"][0]["is_new"] is None

    def test_html(self, tmp_path: Path) -> None:
        old = _result(_finding(A), _finding(A, component="gone", title="<script>1</script>"))
        new = _result(_finding(A), _finding(B, component="other"), checked_urls=[A])
        page = generate_html_report(_compare(tmp_path, old, new))
        assert "1 new finding(s), 1 known, 1 no longer" in page
        assert '-badge">New</span>' in page
        assert '-badge">Known</span>' in page
        assert "&lt;script&gt;1" in page
        assert "<script>" not in page
        assert 'id="baseline"' not in generate_html_report(new)


class TestCommandLine:
    @pytest.fixture(autouse=True)
    def _site(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.status: dict[str, int] = {}
        self.pages = {"/": '<a href="/files/">x</a>', "/files/": "<title>Index of /files</title>"}

        def respond(request: httpx.Request) -> httpx.Response:
            if request.url.scheme == "http" or request.url.path not in self.pages:
                return httpx.Response(404)
            text = self.pages[request.url.path]
            status = self.status.get(request.url.path, 200)
            if not status:
                raise httpx.ConnectError("refused")
            return httpx.Response(status, headers={"content-type": "text/html"}, text=text)

        def orchestrator(config: ScanConfig) -> ScanOrchestrator:
            return ScanOrchestrator(config, transport=httpx.MockTransport(respond))

        monkeypatch.setattr(cli, "ScanOrchestrator", orchestrator)

    def _scan(self, *options: str) -> tuple[int, str]:
        result = CliRunner().invoke(cli.app, ["scan", TARGET, "--yes", *options])
        return result.exit_code, " ".join(result.output.split())

    def test_only_new_findings_fail_the_scan(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from zelythion.checks.disclosure import DirectoryListingCheck

        make = DirectoryListingCheck._finding

        def serious(check: DirectoryListingCheck, *args: object, **fields: object) -> Finding:
            return make(check, *args, **(fields | {"severity": Severity.high}))  # type: ignore[arg-type]

        monkeypatch.setattr(DirectoryListingCheck, "_finding", serious)
        report = str(tmp_path / "report.json")
        assert self._scan("--output", report)[0] == 1

        code, output = self._scan("--baseline", report)
        assert code == 0
        assert "0 new" in output
        assert "(known)" in output

        self.pages["/"] += '<a href="/more/">x</a>'
        self.pages["/more/"] = "<title>Index of /more</title>"
        assert self._scan("--baseline", report)[0] == 1

        self.pages = {"/": '<a href="/files/">x</a>'}  # The page is gone.
        code, output = self._scan("--baseline", report)
        assert code == 0
        assert "No longer found: DSC-001" in output

    @pytest.mark.parametrize("reason", ["refused", "error", "limit", "not linked"])
    def test_page_that_was_not_seen_is_not_called_fixed(self, tmp_path: Path, reason: str) -> None:
        report = str(tmp_path / "report.json")
        self._scan("--output", report)
        self.status["/files/"] = {"refused": 0, "error": 503}.get(reason, 200)
        if reason == "not linked":
            self.pages["/"] = "x"
        limit = "1" if reason == "limit" else "50"
        _, output = self._scan("--baseline", report, "--max-pages", limit)
        assert "No longer found: DSC-001" not in output
        assert "0 on pages that were not checked again" not in output

    def test_report_must_not_replace_the_baseline(self, tmp_path: Path) -> None:
        report = str(tmp_path / "report.json")
        self._scan("--output", report)
        code, output = self._scan("--baseline", report, "--output", report)
        assert code == 10
        assert "would replace the baseline" in output

    def test_unusable_baseline_stops_before_the_scan(self, tmp_path: Path) -> None:
        code, output = self._scan("--baseline", str(tmp_path / "missing.json"))
        assert code == 10
        assert "Cannot read the baseline" in output
        path = tmp_path / "text.json"
        path.write_text("x")
        code, output = self._scan("--baseline", str(path))
        assert code == 10
        assert "Starting scan" not in output
