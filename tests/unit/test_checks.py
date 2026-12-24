"""
Unit tests for security header and cookie checks.

Tests verify that each check:
  - Fires when the relevant header/attribute is absent.
  - Does NOT fire when the header/attribute is correctly set.
  - Produces findings with the correct check_id, severity, and confidence.
  - Does NOT fire on non-HTML responses where appropriate.
  - Does NOT fire on HSTS for HTTP (not HTTPS) responses.
  - Cookie checks fire per-cookie when multiple cookies are set.
  - SameSite=None without Secure is treated as higher severity.

No network requests are made.
"""

from __future__ import annotations

import time

import pytest

from zelythion.checks.cookies import (
    MissingHttpOnlyFlagCheck,
    MissingSecureFlagCheck,
    WeakSameSiteCheck,
    parse_set_cookie,
)
from zelythion.checks.headers import (
    MissingCSPCheck,
    MissingHSTSCheck,
    MissingPermissionsPolicyCheck,
    MissingReferrerPolicyCheck,
    MissingXContentTypeOptionsCheck,
    MissingXFrameOptionsCheck,
    ServerVersionDisclosureCheck,
)
from zelythion.http_client import HttpResponse, SetCookie
from zelythion.models import Confidence, Finding, Severity

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_response(
    url: str = "https://example.com/",
    status: int = 200,
    headers: dict[str, str] | None = None,
    body: bytes = b"<html><body>Hello</body></html>",
    cookies: list[str] | None = None,
) -> HttpResponse:
    base_headers = {"content-type": "text/html; charset=utf-8"}
    if headers:
        base_headers.update(headers)
    return HttpResponse(
        url=url,
        status_code=status,
        headers={k.lower(): v for k, v in base_headers.items()},
        body=body,
        set_cookies=[SetCookie(url, header) for header in cookies or []],
        elapsed_ms=50.0,
    )


# ---------------------------------------------------------------------------
# HDR-001 — CSP
# ---------------------------------------------------------------------------


class TestMissingCSP:
    def setup_method(self) -> None:
        self.check = MissingCSPCheck()

    def test_fires_when_csp_absent(self) -> None:
        resp = _make_response()
        findings = self.check.run(resp)
        assert len(findings) == 1
        assert findings[0].check_id == "HDR-001"
        assert findings[0].severity == Severity.medium
        assert findings[0].confidence == Confidence.confirmed

    def test_no_finding_when_csp_present(self) -> None:
        resp = _make_response(headers={"content-security-policy": "default-src 'self'"})
        assert self.check.run(resp) == []

    def test_no_finding_on_404(self) -> None:
        resp = _make_response(status=404)
        assert self.check.run(resp) == []

    def test_no_finding_on_json_response(self) -> None:
        resp = _make_response(
            headers={"content-type": "application/json"},
            body=b'{"key": "value"}',
        )
        assert self.check.run(resp) == []

    def test_finding_contains_affected_url(self) -> None:
        resp = _make_response(url="https://example.com/login")
        findings = self.check.run(resp)
        assert findings[0].affected_url == "https://example.com/login"

    def test_finding_has_owasp_mapping(self) -> None:
        resp = _make_response()
        findings = self.check.run(resp)
        assert findings[0].owasp is not None
        assert findings[0].owasp.category_id == "A02"


# ---------------------------------------------------------------------------
# HDR-002 — X-Content-Type-Options
# ---------------------------------------------------------------------------


class TestMissingXContentTypeOptions:
    def setup_method(self) -> None:
        self.check = MissingXContentTypeOptionsCheck()

    def test_fires_when_header_absent(self) -> None:
        resp = _make_response()
        findings = self.check.run(resp)
        assert len(findings) == 1
        assert findings[0].check_id == "HDR-002"
        assert findings[0].severity == Severity.low

    def test_no_finding_with_nosniff(self) -> None:
        resp = _make_response(headers={"x-content-type-options": "nosniff"})
        assert self.check.run(resp) == []

    def test_fires_with_wrong_value(self) -> None:
        resp = _make_response(headers={"x-content-type-options": "sniff"})
        assert len(self.check.run(resp)) == 1

    def test_no_finding_on_404(self) -> None:
        assert self.check.run(_make_response(status=404)) == []


# ---------------------------------------------------------------------------
# HDR-003 — X-Frame-Options
# ---------------------------------------------------------------------------


class TestMissingXFrameOptions:
    def setup_method(self) -> None:
        self.check = MissingXFrameOptionsCheck()

    def test_fires_when_absent(self) -> None:
        findings = self.check.run(_make_response())
        assert len(findings) == 1
        assert findings[0].check_id == "HDR-003"

    def test_no_finding_with_xfo_deny(self) -> None:
        resp = _make_response(headers={"x-frame-options": "DENY"})
        assert self.check.run(resp) == []

    def test_no_finding_with_xfo_sameorigin(self) -> None:
        resp = _make_response(headers={"x-frame-options": "SAMEORIGIN"})
        assert self.check.run(resp) == []

    def test_no_finding_with_csp_frame_ancestors(self) -> None:
        resp = _make_response(headers={"content-security-policy": "frame-ancestors 'none'"})
        assert self.check.run(resp) == []

    def test_no_finding_on_404(self) -> None:
        assert self.check.run(_make_response(status=404)) == []


# ---------------------------------------------------------------------------
# HDR-004 — HSTS
# ---------------------------------------------------------------------------


class TestMissingHSTS:
    def setup_method(self) -> None:
        self.check = MissingHSTSCheck()

    def test_fires_on_https_without_hsts(self) -> None:
        findings = self.check.run(_make_response(url="https://example.com/"))
        assert len(findings) == 1
        assert findings[0].check_id == "HDR-004"

    def test_no_finding_with_hsts(self) -> None:
        resp = _make_response(
            url="https://example.com/",
            headers={"strict-transport-security": "max-age=31536000"},
        )
        assert self.check.run(resp) == []

    def test_no_finding_on_http(self) -> None:
        # HSTS is meaningless on plain HTTP — must NOT fire.
        resp = _make_response(url="http://example.com/")
        assert self.check.run(resp) == []

    def test_no_finding_on_404(self) -> None:
        assert self.check.run(_make_response(status=404)) == []

    def test_owasp_a04_mapped(self) -> None:
        findings = self.check.run(_make_response(url="https://example.com/"))
        assert findings[0].owasp is not None
        assert findings[0].owasp.category_id == "A04"


# ---------------------------------------------------------------------------
# HDR-005 — Referrer-Policy
# ---------------------------------------------------------------------------


class TestMissingReferrerPolicy:
    def setup_method(self) -> None:
        self.check = MissingReferrerPolicyCheck()

    def test_fires_when_absent(self) -> None:
        findings = self.check.run(_make_response())
        assert len(findings) == 1
        assert findings[0].check_id == "HDR-005"
        assert findings[0].severity == Severity.low

    def test_no_finding_when_present(self) -> None:
        resp = _make_response(headers={"referrer-policy": "strict-origin-when-cross-origin"})
        assert self.check.run(resp) == []


# ---------------------------------------------------------------------------
# HDR-006 — Permissions-Policy
# ---------------------------------------------------------------------------


class TestMissingPermissionsPolicy:
    def setup_method(self) -> None:
        self.check = MissingPermissionsPolicyCheck()

    def test_fires_when_absent(self) -> None:
        findings = self.check.run(_make_response())
        assert len(findings) == 1
        assert findings[0].check_id == "HDR-006"
        assert findings[0].severity == Severity.info

    def test_no_finding_with_permissions_policy(self) -> None:
        resp = _make_response(headers={"permissions-policy": "camera=()"})
        assert self.check.run(resp) == []

    def test_no_finding_with_legacy_feature_policy(self) -> None:
        resp = _make_response(headers={"feature-policy": "camera 'none'"})
        assert self.check.run(resp) == []


# ---------------------------------------------------------------------------
# HDR-007 — Server version disclosure
# ---------------------------------------------------------------------------


class TestServerVersionDisclosure:
    def setup_method(self) -> None:
        self.check = ServerVersionDisclosureCheck()

    def test_fires_on_apache_with_version(self) -> None:
        resp = _make_response(headers={"server": "Apache/2.4.51 (Ubuntu)"})
        findings = self.check.run(resp)
        assert len(findings) == 1
        assert findings[0].check_id == "HDR-007"
        assert findings[0].severity == Severity.info

    def test_fires_on_nginx_with_version(self) -> None:
        resp = _make_response(headers={"server": "nginx/1.18.0"})
        assert len(self.check.run(resp)) == 1

    def test_no_finding_without_server_header(self) -> None:
        resp = _make_response()  # no server header
        assert self.check.run(resp) == []

    def test_no_finding_generic_server_header(self) -> None:
        # "nginx" alone without a version should not fire.
        resp = _make_response(headers={"server": "nginx"})
        assert self.check.run(resp) == []

    def test_no_finding_on_cloudflare(self) -> None:
        resp = _make_response(headers={"server": "cloudflare"})
        assert self.check.run(resp) == []


# ---------------------------------------------------------------------------
# Cookie parser
# ---------------------------------------------------------------------------


class TestCookieParser:
    def test_parses_secure_flag(self) -> None:
        c = parse_set_cookie("session=abc; Secure; HttpOnly; SameSite=Strict")
        assert c.secure is True

    def test_parses_httponly_flag(self) -> None:
        c = parse_set_cookie("session=abc; HttpOnly")
        assert c.http_only is True

    def test_parses_samesite_strict(self) -> None:
        c = parse_set_cookie("token=xyz; SameSite=Strict")
        assert c.same_site == "strict"

    def test_parses_samesite_none(self) -> None:
        c = parse_set_cookie("token=xyz; SameSite=None; Secure")
        assert c.same_site == "none"
        assert c.secure is True

    def test_absent_flags_default_false(self) -> None:
        c = parse_set_cookie("pref=dark")
        assert c.secure is False
        assert c.http_only is False
        assert c.same_site is None

    def test_parses_cookie_name(self) -> None:
        c = parse_set_cookie("my_session=abc123; Path=/")
        assert c.name == "my_session"


# ---------------------------------------------------------------------------
# CKI-001 — Secure flag
# ---------------------------------------------------------------------------


class TestMissingSecureFlag:
    def setup_method(self) -> None:
        self.check = MissingSecureFlagCheck()

    def test_fires_on_https_cookie_without_secure(self) -> None:
        resp = _make_response(
            url="https://example.com/",
            cookies=["session=abc; HttpOnly; SameSite=Strict"],
        )
        findings = self.check.run(resp)
        assert len(findings) == 1
        assert findings[0].check_id == "CKI-001"

    def test_no_finding_with_secure_flag(self) -> None:
        resp = _make_response(
            url="https://example.com/",
            cookies=["session=abc; Secure; HttpOnly"],
        )
        assert self.check.run(resp) == []

    def test_no_finding_on_http_response(self) -> None:
        # Secure flag check must not fire on HTTP — the transport is the issue.
        resp = _make_response(
            url="http://example.com/",
            cookies=["session=abc; HttpOnly"],
        )
        assert self.check.run(resp) == []

    def test_no_finding_when_no_cookies(self) -> None:
        resp = _make_response(url="https://example.com/")
        assert self.check.run(resp) == []


# ---------------------------------------------------------------------------
# CKI-002 — HttpOnly flag
# ---------------------------------------------------------------------------


class TestMissingHttpOnlyFlag:
    def setup_method(self) -> None:
        self.check = MissingHttpOnlyFlagCheck()

    def test_fires_without_httponly(self) -> None:
        resp = _make_response(
            cookies=["session=abc; Secure; SameSite=Strict"],
        )
        findings = self.check.run(resp)
        assert len(findings) == 1
        assert findings[0].check_id == "CKI-002"

    def test_no_finding_with_httponly(self) -> None:
        resp = _make_response(
            cookies=["session=abc; HttpOnly; Secure"],
        )
        assert self.check.run(resp) == []

    def test_no_finding_when_no_cookies(self) -> None:
        resp = _make_response()
        assert self.check.run(resp) == []


# ---------------------------------------------------------------------------
# CKI-003 — SameSite
# ---------------------------------------------------------------------------


class TestWeakSameSite:
    def setup_method(self) -> None:
        self.check = WeakSameSiteCheck()

    def test_fires_when_samesite_absent(self) -> None:
        resp = _make_response(cookies=["session=abc; Secure; HttpOnly"])
        findings = self.check.run(resp)
        assert len(findings) == 1
        assert findings[0].check_id == "CKI-003"
        assert findings[0].severity == Severity.low

    def test_samesite_none_without_secure_is_high(self) -> None:
        resp = _make_response(
            url="https://example.com/",
            cookies=["session=abc; SameSite=None"],
        )
        findings = self.check.run(resp)
        assert len(findings) == 1
        assert findings[0].severity == Severity.high

    def test_samesite_none_with_secure_is_medium(self) -> None:
        resp = _make_response(
            url="https://example.com/",
            cookies=["session=abc; SameSite=None; Secure"],
        )
        findings = self.check.run(resp)
        assert len(findings) == 1
        assert findings[0].severity == Severity.medium

    def test_no_finding_with_samesite_strict(self) -> None:
        resp = _make_response(cookies=["session=abc; SameSite=Strict; Secure"])
        assert self.check.run(resp) == []

    def test_no_finding_with_samesite_lax(self) -> None:
        resp = _make_response(cookies=["session=abc; SameSite=Lax; Secure"])
        assert self.check.run(resp) == []

    def test_no_finding_when_no_cookies(self) -> None:
        assert self.check.run(_make_response()) == []


# ---------------------------------------------------------------------------
# Header values that look like protection but are not
# ---------------------------------------------------------------------------


class TestIneffectiveHeaderValues:
    @pytest.mark.parametrize("value", ["ALLOW-FROM https://a.example", "ALLOWALL", ""])
    def test_invalid_x_frame_options_reported(self, value: str) -> None:
        response = _make_response(headers={"x-frame-options": value})
        assert len(MissingXFrameOptionsCheck().run(response)) == 1

    def test_duplicated_x_frame_options_accepted(self) -> None:
        response = _make_response(headers={"x-frame-options": "SAMEORIGIN, sameorigin"})
        assert MissingXFrameOptionsCheck().run(response) == []

    @pytest.mark.parametrize("value", ["max-age=0", "includeSubDomains", "max-age=abc"])
    def test_disabled_hsts_reported(self, value: str) -> None:
        findings = MissingHSTSCheck().run(
            _make_response(headers={"strict-transport-security": value})
        )
        assert findings[0].evidence.observed_value == value

    @pytest.mark.parametrize("value", ["includeSubDomains; Max-Age=600", 'max-age="600"'])
    def test_hsts_directive_order_and_quoting_accepted(self, value: str) -> None:
        response = _make_response(headers={"strict-transport-security": value})
        assert MissingHSTSCheck().run(response) == []

    @pytest.mark.parametrize(
        ("value", "protects"),
        [
            ("SAMEORIGIN, DENY", True),
            ("DENY, unknown", True),
            ("ALLOWALL, unknown", True),
            ("unknown, other", False),
            ("DENY;", False),
        ],
    )
    def test_contradicting_x_frame_options(self, value: str, protects: bool) -> None:
        findings = MissingXFrameOptionsCheck().run(
            _make_response(headers={"x-frame-options": value})
        )
        assert (findings == []) is protects

    @pytest.mark.parametrize(
        ("value", "effective"),
        [
            (" NoSniff ", True),
            ("nosniff, other", True),
            ("other, nosniff", False),
            ("nosniff; x", False),
            ("no-nosniff", False),
        ],
    )
    def test_only_the_first_content_type_option_counts(self, value: str, effective: bool) -> None:
        findings = MissingXContentTypeOptionsCheck().run(
            _make_response(headers={"x-content-type-options": value})
        )
        assert (findings == []) is effective

    def test_meta_csp_accepted(self) -> None:
        body = b'<meta http-equiv="Content-Security-Policy" content="default-src none">'
        assert MissingCSPCheck().run(_make_response(body=body)) == []

    @pytest.mark.parametrize(
        "server", ["Microsoft-IIS/10.0", "Werkzeug/3.0 Python/3.12", "Apache 2.4"]
    )
    def test_other_versioned_servers_reported(self, server: str) -> None:
        assert ServerVersionDisclosureCheck().run(_make_response(headers={"server": server}))


# ---------------------------------------------------------------------------
# Cookie details
# ---------------------------------------------------------------------------


class TestReferrerPolicyValues:
    @staticmethod
    def _run(header: str | None, *meta: str) -> list[Finding]:
        tags = "".join(f'<meta name="Referrer" content="{value}">' for value in meta)
        headers = {} if header is None else {"referrer-policy": header}
        return MissingReferrerPolicyCheck().run(_make_response(headers=headers, body=tags.encode()))

    @pytest.mark.parametrize(
        ("header", "meta"),
        [
            ("unsafe-url", []),
            ("No-Referrer-When-Downgrade", []),
            ("no-referrer, unsafe-url", []),
            ("unsafe-url, unknown", []),
            ("no-referrer", ["unsafe-url"]),
            ("unsafe-url", ["unknown"]),
            (None, ["always"]),
        ],
    )
    def test_policy_that_exposes_urls_reported(self, header: str | None, meta: list[str]) -> None:
        findings = self._run(header, *meta)
        assert findings[0].title == "Referrer-Policy exposes full URLs to other sites"

    @pytest.mark.parametrize("header", ["", "unknown"])
    def test_invalid_policy_counts_as_missing(self, header: str) -> None:
        assert self._run(header)[0].title == "Missing Referrer-Policy header"

    @pytest.mark.parametrize(
        ("header", "meta"),
        [
            ("unsafe-url, no-referrer", []),
            ("unsafe-url", ["same-origin"]),
            ("no-referrer", ["no-referrer, unsafe-url"]),
            (None, ["never"]),
            (None, ["unsafe-url", "origin"]),
        ],
    )
    def test_last_valid_policy_applies(self, header: str | None, meta: list[str]) -> None:
        assert self._run(header, *meta) == []


class TestPermissionsPolicySyntax:
    @staticmethod
    def _run(value: str) -> list[Finding]:
        response = _make_response(headers={"permissions-policy": value})
        return MissingPermissionsPolicyCheck().run(response)

    @pytest.mark.parametrize(
        "value",
        [
            "camera=(), microphone=()",
            'camera=(self "https://a.example"), usb=*',
            "camera=( self )\t,usb=()",
            'camera=();report-to="x", usb=(self;a=1)',
            "camera, usb=?0, midi=1.5, hid=:aGk=:",
        ],
    )
    def test_valid(self, value: str) -> None:
        assert self._run(value) == []

    @pytest.mark.parametrize(
        "value",
        [
            "camera 'none'; microphone 'none'",
            "camera=('self')",
            "camera=();microphone=()",
            "camera=(), usb 'none'",
            "camera=(),",
            "camera = ()",
            "Camera=()",
            "camera=(",
        ],
    )
    def test_header_that_browsers_ignore_is_reported(self, value: str) -> None:
        findings = self._run(value)
        assert "no effect" in findings[0].title
        assert findings[0].evidence.observed_value == value

    @pytest.mark.parametrize(
        "hostile", ["a=(" + " " * 90_000 + "x", "a=(" + "b;c=d " * 15_000 + "'"]
    )
    def test_hostile_values_are_rejected_quickly(self, hostile: str) -> None:
        started = time.perf_counter()
        assert len(self._run(hostile)) == 1
        assert time.perf_counter() - started < 1.0


class TestCookieDetails:
    @pytest.mark.parametrize(
        "header",
        [
            "sid=; Max-Age=0",
            "sid=deleted; Max-Age=-1; Path=/",
            "sid=; Max-Age=00",
            "sid=; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
            "sid=; expires=Thu, 01-Jan-1970 00:00:00 GMT",
        ],
    )
    def test_cookie_deletion_ignored(self, header: str) -> None:
        response = _make_response(cookies=[header])
        assert MissingSecureFlagCheck().run(response) == []
        assert MissingHttpOnlyFlagCheck().run(response) == []

    @pytest.mark.parametrize(
        "header",
        [
            "sid=x; Max-Age=600; Expires=Thu, 01 Jan 1970 00:00:00 GMT",  # Max-Age wins.
            "sid=x; Expires=Fri, 01 Jan 2100 00:00:00 GMT",
            "sid=x; Expires=garbage; Max-Age=garbage",
            "sid=x; Max-Age=+0",
        ],
    )
    def test_live_cookie_reported(self, header: str) -> None:
        assert len(MissingHttpOnlyFlagCheck().run(_make_response(cookies=[header]))) == 1

    def test_lifetime_left_out_so_that_repeats_can_be_merged(self) -> None:
        cookie = parse_set_cookie("sid=[REDACTED]; Expires=Fri, 01 Jan 2100 00:00:00 GMT; Path=/")
        assert cookie.observed == "sid=[REDACTED]; Path=/"

    def test_cookie_attributed_to_the_url_that_set_it(self) -> None:
        response = _make_response(url="https://example.com/en")
        response.set_cookies = [SetCookie("https://example.com/", "sid=[REDACTED]")]
        findings = MissingSecureFlagCheck().run(response)
        assert findings[0].affected_url == "https://example.com/"

    def test_one_finding_per_cookie(self) -> None:
        response = _make_response(cookies=["a=1", "b=2", "c=3; HttpOnly"])
        components = [f.affected_component for f in MissingHttpOnlyFlagCheck().run(response)]
        assert components == ["Cookie: a", "Cookie: b"]
