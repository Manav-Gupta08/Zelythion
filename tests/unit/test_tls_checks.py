"""
Unit tests for TLS/transport security checks (TLS-001, TLS-002, TLS-003).

All tests use mock HttpResponse objects — no network requests are made.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from zelythion.checks.tls import (
    CertificateExpiryCheck,
    MissingHttpsRedirectCheck,
    PlainHttpTargetCheck,
    SensitivePlainHttpPageCheck,
)
from zelythion.http_client import HttpResponse, TlsInfo
from zelythion.models import Confidence, Finding, Severity

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_response(
    url: str = "https://example.com/",
    status: int = 200,
    headers: dict[str, str] | None = None,
    body: bytes = b"<html><body>Hello</body></html>",
    redirect_chain: list[str] | None = None,
) -> HttpResponse:
    base_headers = {"content-type": "text/html; charset=utf-8"}
    if headers:
        base_headers.update(headers)
    return HttpResponse(
        url=url,
        status_code=status,
        headers={k.lower(): v for k, v in base_headers.items()},
        body=body,
        elapsed_ms=45.0,
        redirect_chain=redirect_chain or [],
    )


# ---------------------------------------------------------------------------
# TLS-001 — PlainHttpTargetCheck
# ---------------------------------------------------------------------------


class TestPlainHttpTargetCheck:
    def setup_method(self) -> None:
        self.check = PlainHttpTargetCheck()

    def test_fires_on_http_200(self) -> None:
        resp = _make_response(url="http://example.com/")
        findings = self.check.run(resp)
        assert len(findings) == 1
        assert findings[0].check_id == "TLS-001"
        assert findings[0].severity == Severity.high
        assert findings[0].confidence == Confidence.confirmed

    def test_no_finding_on_https(self) -> None:
        resp = _make_response(url="https://example.com/")
        assert self.check.run(resp) == []

    def test_no_finding_on_http_404(self) -> None:
        resp = _make_response(url="http://example.com/missing", status=404)
        assert self.check.run(resp) == []

    def test_fires_on_http_201(self) -> None:
        resp = _make_response(url="http://example.com/resource", status=201)
        findings = self.check.run(resp)
        assert len(findings) == 1

    def test_no_finding_on_http_301(self) -> None:
        resp = _make_response(url="http://example.com/", status=301)
        assert self.check.run(resp) == []

    def test_affected_url_is_request_url(self) -> None:
        resp = _make_response(url="http://example.com/page")
        findings = self.check.run(resp)
        assert findings[0].affected_url == "http://example.com/page"

    def test_owasp_a04_mapped(self) -> None:
        resp = _make_response(url="http://example.com/")
        findings = self.check.run(resp)
        assert findings[0].owasp is not None
        assert findings[0].owasp.category_id == "A04"

    def test_cwe_319_present(self) -> None:
        resp = _make_response(url="http://example.com/")
        findings = self.check.run(resp)
        assert 319 in findings[0].cwe_ids


# ---------------------------------------------------------------------------
# TLS-002 — MissingHttpsRedirectCheck
# ---------------------------------------------------------------------------


class TestMissingHttpsRedirectCheck:
    def setup_method(self) -> None:
        self.check = MissingHttpsRedirectCheck()

    def test_fires_on_http_200_without_redirect(self) -> None:
        resp = _make_response(url="http://example.com/")
        findings = self.check.run(resp)
        assert len(findings) == 1
        assert findings[0].check_id == "TLS-002"
        assert findings[0].severity == Severity.high

    def test_no_finding_on_https_200(self) -> None:
        resp = _make_response(url="https://example.com/")
        assert self.check.run(resp) == []

    def test_no_finding_on_http_301(self) -> None:
        # A 301 redirect is the correct behaviour — no finding.
        resp = _make_response(url="http://example.com/", status=301)
        assert self.check.run(resp) == []

    def test_no_finding_when_redirect_chain_ends_at_https(self) -> None:
        # If the chain ended at https, we should not fire.
        resp = _make_response(
            url="https://example.com/",
            redirect_chain=["http://example.com/"],
        )
        assert self.check.run(resp) == []

    def test_no_finding_on_http_404(self) -> None:
        resp = _make_response(url="http://example.com/missing", status=404)
        assert self.check.run(resp) == []

    def test_evidence_has_expected_value(self) -> None:
        resp = _make_response(url="http://example.com/")
        findings = self.check.run(resp)
        assert "https" in (findings[0].evidence.expected_value or "")


# ---------------------------------------------------------------------------
# TLS-003 — SensitivePlainHttpPageCheck
# ---------------------------------------------------------------------------


class TestSensitivePlainHttpPageCheck:
    def setup_method(self) -> None:
        self.check = SensitivePlainHttpPageCheck()

    def test_fires_on_http_login_path(self) -> None:
        resp = _make_response(url="http://example.com/login")
        findings = self.check.run(resp)
        assert len(findings) == 1
        assert findings[0].check_id == "TLS-003"
        assert findings[0].severity == Severity.critical
        assert findings[0].confidence == Confidence.probable

    def test_fires_on_http_admin_path(self) -> None:
        resp = _make_response(url="http://example.com/admin/dashboard")
        findings = self.check.run(resp)
        assert len(findings) == 1

    def test_fires_on_http_checkout(self) -> None:
        resp = _make_response(url="http://example.com/checkout")
        findings = self.check.run(resp)
        assert len(findings) == 1

    def test_fires_on_api_path(self) -> None:
        resp = _make_response(url="http://example.com/api/v1/users")
        findings = self.check.run(resp)
        assert len(findings) == 1

    def test_no_finding_on_https_login(self) -> None:
        resp = _make_response(url="https://example.com/login")
        assert self.check.run(resp) == []

    def test_no_finding_on_http_regular_path(self) -> None:
        resp = _make_response(url="http://example.com/about")
        assert self.check.run(resp) == []

    def test_no_finding_on_http_404(self) -> None:
        resp = _make_response(url="http://example.com/login", status=404)
        assert self.check.run(resp) == []

    def test_no_finding_on_http_500(self) -> None:
        resp = _make_response(url="http://example.com/login", status=500)
        assert self.check.run(resp) == []

    def test_has_false_positive_notes(self) -> None:
        resp = _make_response(url="http://example.com/login")
        findings = self.check.run(resp)
        assert findings[0].false_positive_notes is not None
        assert len(findings[0].false_positive_notes) > 0

    @pytest.mark.parametrize(
        "path", ["/login.php", "/en/login", "/user/sign-in/", "/ADMIN", "/api", "/wp-login.php"]
    )
    def test_whole_segments_match(self, path: str) -> None:
        assert len(self.check.run(_make_response(url=f"http://example.com{path}"))) == 1

    @pytest.mark.parametrize(
        "path", ["/authors", "/payload", "/profiles-in-courage", "/docs/api/", "/securenotes"]
    )
    def test_lookalike_paths_do_not_match(self, path: str) -> None:
        assert self.check.run(_make_response(url=f"http://example.com{path}")) == []


# ---------------------------------------------------------------------------
# TLS-004: CertificateExpiryCheck
# ---------------------------------------------------------------------------


class TestCertificateExpiryCheck:
    def _run(self, expires_in: timedelta | None) -> list[Finding]:
        response = _make_response()
        expires_at = datetime.now(tz=UTC) + expires_in if expires_in is not None else None
        response.tls = TlsInfo(certificate_expires_at=expires_at)
        return CertificateExpiryCheck().run(response)

    def test_severity_rises_as_expiry_approaches(self) -> None:
        assert self._run(timedelta(days=10))[0].severity == Severity.low
        assert self._run(timedelta(days=2))[0].severity == Severity.medium

    def test_no_finding_with_enough_validity_left(self) -> None:
        assert self._run(timedelta(days=30)) == []

    def test_no_finding_without_certificate_details(self) -> None:
        assert self._run(None) == []
        assert CertificateExpiryCheck().run(_make_response(url="http://example.com/")) == []
