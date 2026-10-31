"""
Unit tests for HTML report generation.

Tests verify:
  - Reports are generated without raising exceptions.
  - All target-controlled content is HTML-escaped (XSS prevention).
  - Findings appear with correct severity classes.
  - Scan metadata is rendered correctly.
  - Empty-findings case is handled gracefully.
  - Redaction is applied to sensitive URLs.
  - No external HTTP references are embedded.
  - Report is valid HTML structure (basic checks).
"""

from __future__ import annotations

from datetime import UTC, datetime

from zelythion import __version__
from zelythion.models import (
    Confidence,
    DetectionMethod,
    Evidence,
    Finding,
    OWASPMapping,
    ScanResult,
    ScanStats,
    Severity,
)
from zelythion.reporting.html_report import generate_html_report

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _minimal_result(findings: list[Finding] | None = None) -> ScanResult:
    return ScanResult(
        scanner_version=__version__,
        target="https://example.com/",
        scan_profile="passive",
        started_at=datetime(2024, 1, 15, 10, 0, 0, tzinfo=UTC),
        completed_at=datetime(2024, 1, 15, 10, 0, 30, tzinfo=UTC),
        findings=findings or [],
        stats=ScanStats(
            total_requests=5,
            pages_discovered=3,
            checks_executed=15,
            checks_skipped=0,
            duration_seconds=30.0,
            errors=0,
        ),
    )


def _make_finding(
    check_id: str = "HDR-001",
    severity: Severity = Severity.medium,
    title: str = "Test finding title",
    description: str = "Test description.",
    affected_url: str = "https://example.com/",
) -> Finding:
    return Finding(
        check_id=check_id,
        title=title,
        description=description,
        severity=severity,
        confidence=Confidence.confirmed,
        detection_method=DetectionMethod.passive_header,
        affected_url=affected_url,
        evidence=Evidence(
            summary="Test evidence summary.",
            observed_value="(header absent)",
            expected_value="Header: value",
        ),
        remediation="Add the missing header.",
        references=["https://owasp.org/example"],
        owasp=OWASPMapping(
            edition="2025",
            category_id="A02",
            category_name="Security Misconfiguration",
        ),
        cwe_ids=[693],
        scanner_version=__version__,
    )


# ---------------------------------------------------------------------------
# Basic generation
# ---------------------------------------------------------------------------


class TestHtmlReportGeneration:
    def test_generates_without_raising(self) -> None:
        result = _minimal_result()
        report = generate_html_report(result)
        assert isinstance(report, str)
        assert len(report) > 100

    def test_contains_doctype(self) -> None:
        report = generate_html_report(_minimal_result())
        assert report.strip().startswith("<!DOCTYPE html>")

    def test_contains_charset_meta(self) -> None:
        report = generate_html_report(_minimal_result())
        assert 'charset="UTF-8"' in report or "charset=UTF-8" in report

    def test_target_appears_in_report(self) -> None:
        report = generate_html_report(_minimal_result())
        assert "example.com" in report

    def test_scanner_version_appears(self) -> None:
        report = generate_html_report(_minimal_result())
        assert __version__ in report

    def test_no_findings_message_when_empty(self) -> None:
        report = generate_html_report(_minimal_result(findings=[]))
        assert "No findings detected" in report

    def test_scan_profile_in_report(self) -> None:
        report = generate_html_report(_minimal_result())
        assert "Passive" in report or "passive" in report


# ---------------------------------------------------------------------------
# Finding rendering
# ---------------------------------------------------------------------------


class TestHtmlFindingRendering:
    def test_finding_title_rendered(self) -> None:
        finding = _make_finding(title="Missing CSP header")
        report = generate_html_report(_minimal_result(findings=[finding]))
        assert "Missing CSP header" in report

    def test_finding_check_id_rendered(self) -> None:
        finding = _make_finding(check_id="HDR-001")
        report = generate_html_report(_minimal_result(findings=[finding]))
        assert "HDR-001" in report

    def test_finding_severity_rendered(self) -> None:
        finding = _make_finding(severity=Severity.high)
        report = generate_html_report(_minimal_result(findings=[finding]))
        assert "HIGH" in report or "sev-high" in report

    def test_critical_severity_badge_present(self) -> None:
        finding = _make_finding(severity=Severity.critical)
        report = generate_html_report(_minimal_result(findings=[finding]))
        assert "sev-critical" in report

    def test_remediation_rendered(self) -> None:
        finding = _make_finding()
        report = generate_html_report(_minimal_result(findings=[finding]))
        assert "Add the missing header" in report

    def test_owasp_mapping_rendered(self) -> None:
        finding = _make_finding()
        report = generate_html_report(_minimal_result(findings=[finding]))
        assert "A02" in report

    def test_cwe_link_rendered(self) -> None:
        finding = _make_finding()
        report = generate_html_report(_minimal_result(findings=[finding]))
        assert "CWE-693" in report or "cwe.mitre.org" in report

    def test_multiple_findings_all_rendered(self) -> None:
        findings = [
            _make_finding(check_id="HDR-001", severity=Severity.medium),
            _make_finding(check_id="HDR-002", severity=Severity.low),
            _make_finding(check_id="CKI-001", severity=Severity.high),
        ]
        report = generate_html_report(_minimal_result(findings=findings))
        assert "HDR-001" in report
        assert "HDR-002" in report
        assert "CKI-001" in report


# ---------------------------------------------------------------------------
# XSS prevention — target-controlled content is HTML-escaped
# ---------------------------------------------------------------------------


class TestXssPrevention:
    def test_xss_in_finding_title_is_escaped(self) -> None:
        """A finding title containing HTML special chars must be escaped."""
        xss_payload = "<script>alert(1)</script>"
        finding = _make_finding(title=xss_payload)
        report = generate_html_report(_minimal_result(findings=[finding]))
        # The literal tag must not appear unescaped.
        assert "<script>alert(1)</script>" not in report
        # The escaped form must appear instead.
        assert "&lt;script&gt;" in report

    def test_xss_in_description_is_escaped(self) -> None:
        xss_payload = '<img src=x onerror="alert(document.cookie)">'
        finding = _make_finding(description=xss_payload)
        report = generate_html_report(_minimal_result(findings=[finding]))
        assert "<img src=x onerror=" not in report
        assert "&lt;img" in report

    def test_xss_in_affected_url_is_escaped(self) -> None:
        malicious_url = 'https://example.com/"onmouseover="alert(1)'
        finding = _make_finding(affected_url=malicious_url)
        report = generate_html_report(_minimal_result(findings=[finding]))
        # The unescaped attribute injection must not appear.
        assert '"onmouseover="alert(1)' not in report

    def test_xss_in_evidence_observed_value_is_escaped(self) -> None:
        finding = Finding(
            check_id="HDR-001",
            title="Test",
            description="Test desc",
            severity=Severity.low,
            confidence=Confidence.confirmed,
            detection_method=DetectionMethod.passive_header,
            affected_url="https://example.com/",
            evidence=Evidence(
                summary="Test summary.",
                observed_value='<script>alert("xss")</script>',
                expected_value="safe value",
            ),
            remediation="Fix it.",
            scanner_version=__version__,
        )
        report = generate_html_report(_minimal_result(findings=[finding]))
        assert '<script>alert("xss")</script>' not in report

    def test_target_url_with_html_chars_is_escaped(self) -> None:
        """The target URL containing HTML chars in query params is escaped."""
        result = ScanResult(
            scanner_version=__version__,
            target="https://example.com/?q=<b>bold</b>",
            scan_profile="passive",
            started_at=datetime(2024, 1, 15, 10, 0, 0, tzinfo=UTC),
            findings=[],
            stats=ScanStats(),
        )
        report = generate_html_report(result)
        assert "<b>bold</b>" not in report


# ---------------------------------------------------------------------------
# Sensitive data redaction
# ---------------------------------------------------------------------------


class TestRedactionInHtmlReport:
    def test_sensitive_query_param_redacted(self) -> None:
        finding = _make_finding(affected_url="https://example.com/?token=supersecret&page=1")
        report = generate_html_report(_minimal_result(findings=[finding]))
        assert "supersecret" not in report

    def test_non_sensitive_param_preserved(self) -> None:
        finding = _make_finding(affected_url="https://example.com/?q=search&sort=asc")
        report = generate_html_report(_minimal_result(findings=[finding]))
        assert "q=search" in report


# ---------------------------------------------------------------------------
# No external HTTP dependencies
# ---------------------------------------------------------------------------


class TestNoExternalDependencies:
    def test_no_cdn_stylesheet_links(self) -> None:
        """Report must not load external stylesheets (privacy + offline use)."""
        report = generate_html_report(_minimal_result())
        # External link tags with http should only be in href of findings, not link tags.
        import re

        # Look for <link rel="stylesheet" href="http...
        external_css = re.findall(r'<link[^>]+rel=["\']stylesheet["\'][^>]+href=["\']http', report)
        assert external_css == []

    def test_no_external_script_tags(self) -> None:
        """Report must not load external JavaScript."""
        import re

        report = generate_html_report(_minimal_result())
        external_scripts = re.findall(r'<script[^>]+src=["\']http', report)
        assert external_scripts == []

    def test_report_has_noindex_meta(self) -> None:
        """Reports should not be indexed by search engines."""
        report = generate_html_report(_minimal_result())
        assert "noindex" in report
