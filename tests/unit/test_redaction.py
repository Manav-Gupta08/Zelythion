"""
Unit tests for the redaction utilities and the models that apply them.
"""

from __future__ import annotations

import logging

import pytest

from zelythion import __version__
from zelythion.checks.disclosure import VerboseErrorDisclosureCheck
from zelythion.cli import _redact_log_record
from zelythion.http_client import HttpResponse
from zelythion.models import (
    Confidence,
    DetectionMethod,
    Evidence,
    Finding,
    HttpEvidence,
    ScanResult,
    Severity,
)
from zelythion.utils import (
    display_url,
    redact_headers,
    redact_set_cookie,
    redact_text,
    redact_url_query_params,
    safe_excerpt,
)


class TestUrlRedaction:
    @pytest.mark.parametrize(
        ("url", "expected"),
        [
            ("https://a.example/?token=abc&page=1", "https://a.example/?token=REDACTED&page=1"),
            ("https://a.example/?page=1&API_KEY=abc", "https://a.example/?page=1&API_KEY=REDACTED"),
            ("https://a.example/?t%6Fken=abc", "https://a.example/?t%6Fken=REDACTED"),
            ("https://a.example/#access_token=abc", "https://a.example/#access_token=REDACTED"),
            ("https://user:pw@a.example/x", "https://a.example/x"),  # pragma: allowlist secret
        ],
    )
    def test_sensitive_parts_removed(self, url: str, expected: str) -> None:
        assert redact_url_query_params(url) == expected

    @pytest.mark.parametrize(
        "url",
        [
            "https://a.example/?q=a%20b&empty=&flag",
            "https://a.example/?q=one&q=two",
            "https://a.example/monkey?tokens=3",
        ],
    )
    def test_other_urls_left_exactly_as_they_were(self, url: str) -> None:
        assert redact_url_query_params(url) == url


class TestTextRedaction:
    @pytest.mark.parametrize(
        "secret",
        [
            "Authorization: Bearer abc.def-ghi",
            "AKIAIOSFODNN7EXAMPLE",  # pragma: allowlist secret
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl",  # pragma: allowlist secret
            "password=hunter2hunter2",
            "api_key: 'abcdef123456'",  # pragma: allowlist secret
            "https://user:pw@db.example/",  # pragma: allowlist secret
            "see https://a.example/?token=abc123 for details",
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEabc\n"  # pragma: allowlist secret
            "-----END RSA PRIVATE KEY-----",
            "-----BEGIN PRIVATE KEY-----\nMIIEabc (cut off",  # pragma: allowlist secret
        ],
    )
    def test_secret_redacted(self, secret: str) -> None:
        redacted = redact_text(f"before {secret} after")
        assert "REDACTED" in redacted
        for fragment in ("abc", "AKIA", "eyJ", "hunter2", "user:pw", "MIIE"):
            assert fragment not in redacted

    def test_redaction_is_idempotent(self) -> None:
        once = redact_text("GET /?token=abcdef&x=1 password=abcdef Bearer abcdef")
        assert redact_text(once) == once

    def test_terminal_escape_sequences_stripped(self) -> None:
        assert redact_text("PHP\x1b[2J\x07\x00") == "PHP[2J"

    def test_secret_straddling_the_cut_is_not_half_shown(self) -> None:
        text = "x" * 90 + " Bearer " + "s" * 60
        assert "s" not in safe_excerpt(text, 110)

    def test_long_text_truncated_with_marker(self) -> None:
        assert safe_excerpt("a" * 50, 10) == "a" * 9 + "…"


class TestHeaderRedaction:
    def test_token_in_location_header_redacted(self) -> None:
        headers = redact_headers({"Location": "https://a.example/cb?token=abc&next=/x"})
        assert headers == {"location": "https://a.example/cb?token=REDACTED&next=/x"}

    @pytest.mark.parametrize(
        ("header", "expected"),
        [
            ("sid=abc; Path=/; HttpOnly", "sid=[REDACTED]; Path=/; HttpOnly"),
            ("sid=a=b=c", "sid=[REDACTED]"),
            ("sid=; Max-Age=0", "sid=; Max-Age=0"),
            ("justavalue; Secure", "=[REDACTED]; Secure"),
        ],
    )
    def test_set_cookie_value_redacted(self, header: str, expected: str) -> None:
        assert redact_set_cookie(header) == expected


class TestModelsNeverHoldSecrets:
    def _finding(self, title: str = "Problem", description: str = "Broken.") -> Finding:
        url = "https://a.example/?token=SUPERSECRET"
        return Finding(
            check_id="HDR-001",
            title=f"{title} {url}",
            description=f"{description} {url}",
            affected_url=url,
            affected_component=url,
            remediation=f"Fix {url}",
            severity=Severity.low,
            confidence=Confidence.confirmed,
            detection_method=DetectionMethod.passive_header,
            evidence=Evidence(
                summary=f"Seen at {url}",
                observed_value=url,
                http=HttpEvidence(
                    url=url,
                    response_headers={"Set-Cookie": "sid=SUPERSECRET", "Location": url},
                    response_excerpt=url,
                ),
            ),
            scanner_version=__version__,
        )

    def test_finding_redacts_every_text_field(self) -> None:
        assert "SUPERSECRET" not in self._finding().model_dump_json()

    def test_scan_result_redacts_target_and_errors(self, sample_finding: Finding) -> None:
        result = ScanResult(
            scanner_version=__version__,
            target="https://a.example/?token=SUPERSECRET",
            scan_profile="passive",
            started_at=sample_finding.timestamp,
            errors=["Could not connect to 'https://a.example/?token=SUPERSECRET'"],
        )
        assert "SUPERSECRET" not in result.model_dump_json()

    def test_oversized_target_text_is_shortened_not_rejected(self) -> None:
        finding = self._finding(title="t" * 5000, description="d" * 9000)
        assert len(finding.title) == 200
        assert len(finding.description) == 4000


def test_secrets_are_removed_before_text_is_shortened() -> None:
    token = "ghp_" + "aB3dE6gH9k" * 3 + "mN2pQ5"
    for length in range(120, 210):
        assert token[:12] not in display_url(f"https://example.com/{'a' * length}/{token}")
        body = f"Warning: {'a' * length} {token} on line 3"
        headers = {"content-type": "text/html"}
        response = HttpResponse("https://example.com/", 200, headers, body.encode())
        (finding,) = VerboseErrorDisclosureCheck().run(response)
        assert token[:12] not in finding.model_dump_json()


def test_verbose_log() -> None:
    token = "ghp_" + "aB3dE6gH9k" * 3 + "mN2pQ5"
    record = logging.LogRecord("zelythion", 10, "", 0, "Got %s", (f"/x/{token}",), None)
    assert _redact_log_record(record)
    assert record.getMessage() == "Got /x/[REDACTED]"
