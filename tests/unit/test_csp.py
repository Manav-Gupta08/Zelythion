"""
Unit tests for the Content-Security-Policy checks.

The expected results were compared with what a browser runs under each policy.
"""

from __future__ import annotations

import pytest

from zelythion.checks.csp import WeakCSPCheck
from zelythion.checks.headers import MissingCSPCheck, MissingXFrameOptionsCheck
from zelythion.http_client import HttpResponse
from zelythion.models import Finding, Severity

INLINE = "inline scripts"
ANY_HOST = "scripts from any host"
DATA_URLS = "scripts in data: URLs"

NONCE = "'nonce-abc123=='"
HASH = f"'sha256-{'A' * 43}='"


def _response(
    csp: str | None = None,
    meta: str | None = None,
    status: int = 200,
    headers: dict[str, str] | None = None,
) -> HttpResponse:
    tag = "" if meta is None else f'<meta http-equiv="Content-Security-Policy" content="{meta}">'
    all_headers = {"content-type": "text/html", **(headers or {})}
    if csp is not None:
        all_headers["content-security-policy"] = csp
    return HttpResponse("https://example.com/", status, all_headers, tag.encode())


def _findings(csp: str | None = None, meta: str | None = None) -> list[Finding]:
    return WeakCSPCheck().run(_response(csp, meta))


class TestWeakPolicies:
    @pytest.mark.parametrize(
        ("csp", "risks"),
        [
            ("script-src 'self' 'unsafe-inline'", [INLINE]),
            ("default-src 'self' 'UNSAFE-INLINE'", [INLINE]),
            ("script-src 'unsafe-inline' 'nonce-'", [INLINE]),
            ("script-src 'self'; script-src-attr 'unsafe-inline'", [INLINE]),
            ("script-src 'self'; script-src-elem 'unsafe-inline'", [INLINE]),
            ("script-src-elem 'self'", [INLINE]),
            ("script-src *", [ANY_HOST]),
            ("script-src https:", [ANY_HOST]),
            ("script-src http://*", [ANY_HOST]),
            ("script-src https://*:*", [ANY_HOST]),
            (f"script-src https: {NONCE}", [ANY_HOST]),
            ("script-src 'self' data:", [DATA_URLS]),
            ("default-src * data: 'unsafe-inline'", [INLINE, ANY_HOST, DATA_URLS]),
        ],
    )
    def test_names_what_the_policy_allows(self, csp: str, risks: list[str]) -> None:
        findings = _findings(csp)
        assert [finding.check_id for finding in findings] == ["HDR-008"]
        assert findings[0].severity == Severity.medium
        assert findings[0].evidence.observed_value == f"Allows {', '.join(risks)}"

    @pytest.mark.parametrize("csp", ["", "frame-ancestors 'none'", "upgrade-insecure-requests"])
    def test_policy_without_script_rules(self, csp: str) -> None:
        observed = _findings(csp)[0].evidence.observed_value
        assert observed == "No script-src or default-src directive"

    def test_changing_nonces_do_not_split_findings(self) -> None:
        first, second = (
            _findings(f"script-src https: 'nonce-{nonce}'")[0] for nonce in ("aaaa", "bbbb")
        )
        assert first.evidence.observed_value == second.evidence.observed_value

    def test_long_policies_are_shortened(self) -> None:
        hosts = " ".join(f"https://cdn{n}.example" for n in range(500))
        assert len(_findings(f"script-src 'unsafe-inline' {hosts}")[0].evidence.summary) < 400


class TestSufficientPolicies:
    @pytest.mark.parametrize(
        "csp",
        [
            "default-src 'self'",
            "script-src 'none'",
            "script-src",
            "SCRIPT-SRC  'self'\t;;",
            "script-src https://cdn.example https://*.example.org",
            f"script-src 'unsafe-inline' {NONCE}",
            f"script-src 'unsafe-inline' {HASH}",
            f"script-src 'unsafe-inline' https: 'strict-dynamic' {NONCE}",
            "default-src *; script-src 'self'",
            "script-src 'self'; script-src *",
            "script-src *; script-src-elem 'self'",
            "sandbox; script-src *",
        ],
    )
    def test_no_finding(self, csp: str) -> None:
        assert _findings(csp) == []

    def test_only_successful_html_pages_are_checked(self) -> None:
        check = WeakCSPCheck()
        assert check.run(_response("script-src *", status=404)) == []
        assert check.run(_response("script-src *", headers={"content-type": "text/css"})) == []

    def test_missing_policy_is_left_to_the_other_check(self) -> None:
        response = _response(headers={"content-security-policy-report-only": "script-src *"})
        assert WeakCSPCheck().run(response) == []
        assert len(MissingCSPCheck().run(response)) == 1


class TestSeveralPolicies:
    """Browsers enforce all policies, so only what each of them allows is a gap."""

    def test_one_strict_policy_is_enough(self) -> None:
        assert _findings("script-src 'unsafe-inline', script-src 'self'") == []
        assert _findings("script-src 'unsafe-inline'", meta="script-src 'self'") == []
        assert _findings("script-src 'unsafe-inline', script-src https:") == []

    def test_gap_shared_by_all_policies(self) -> None:
        findings = _findings("script-src * 'unsafe-inline',", meta="default-src 'unsafe-inline'")
        assert findings[0].evidence.observed_value == f"Allows {INLINE}"

    def test_policy_in_a_meta_tag_alone(self) -> None:
        assert _findings(meta="script-src 'self'") == []
        assert len(_findings(meta="script-src *")) == 1

    def test_sandbox_has_no_effect_in_a_meta_tag(self) -> None:
        assert len(_findings(meta="sandbox; script-src *")) == 1


class TestFrameAncestors:
    @pytest.mark.parametrize("csp", ["frame-ancestors *", "frame-ancestors 'self' https:"])
    @pytest.mark.parametrize("frame_options", [None, "DENY"])
    def test_allowing_any_site_is_no_protection(self, csp: str, frame_options: str | None) -> None:
        headers = {"x-frame-options": frame_options} if frame_options else {}
        findings = MissingXFrameOptionsCheck().run(_response(csp, headers=headers))
        assert "allow any site" in (findings[0].evidence.observed_value or "")

    @pytest.mark.parametrize(
        "csp",
        [
            "frame-ancestors 'none'",
            "frame-ancestors",
            "frame-ancestors https://partner.example",
            "frame-ancestors *, frame-ancestors 'self'",
        ],
    )
    def test_limiting_who_can_embed_is_enough(self, csp: str) -> None:
        assert MissingXFrameOptionsCheck().run(_response(csp)) == []
