"""
TLS and transport security checks — OWASP A04:2025 Cryptographic Failures.

Checks implemented:
  TLS-001  Target accessible over plain HTTP (no HTTPS)
  TLS-002  HTTP response does not redirect to HTTPS
  TLS-003  Sensitive page served over HTTP (login, account, checkout paths)

Coverage notes:
- All checks are PASSIVE — they inspect the request URL and response only.
- Deep TLS inspection (certificate validity, cipher suites, protocol version)
  requires a live TLS connection with a capable transport. That is out of scope
  for the current passive scanning phase.
- TLS-001 fires when the target URL itself uses http:// (the scanner sees the
  response directly, so the transport is definitively HTTP).
- TLS-002 fires when an HTTP URL returns a 200 response without redirecting to
  HTTPS first. A proper HTTPS-redirect returns 301/302 to https://.
- TLS-003 is a heuristic: it flags sensitive path prefixes served over HTTP.

False-positive conditions:
- TLS-001: Sites that use http:// for an intermediate redirect to https:// may
  still show a 200 if follow_redirects is disabled. Reviewed in context.
- TLS-002: Not all HTTP 200 responses are security risks — static assets at
  http:// are less sensitive than login pages. Context matters.
- TLS-003: Path matching is heuristic — the path '/login' in a URL does not
  guarantee it contains an actual credential form.

References:
  https://owasp.org/www-project-top-ten/2021/A02_2021-Cryptographic_Failures
  https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html
  https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security
"""

from __future__ import annotations

import logging

from zelythion import __version__
from zelythion.checks.base import BaseCheck
from zelythion.http_client import HttpResponse
from zelythion.models import (
    Confidence,
    DetectionMethod,
    Evidence,
    Finding,
    HttpEvidence,
    OWASPMapping,
    Severity,
)

logger = logging.getLogger(__name__)

_OWASP_A04 = OWASPMapping(
    edition="2025",
    category_id="A04",
    category_name="Cryptographic Failures",
)

# Path prefixes that suggest sensitive functionality served over HTTP.
_SENSITIVE_PATHS: tuple[str, ...] = (
    "/login",
    "/signin",
    "/sign-in",
    "/auth",
    "/account",
    "/profile",
    "/checkout",
    "/payment",
    "/pay",
    "/admin",
    "/dashboard",
    "/settings",
    "/password",
    "/register",
    "/signup",
    "/sign-up",
    "/session",
    "/oauth",
    "/api/",
    "/secure",
)


def _http_evidence(response: HttpResponse) -> HttpEvidence:
    return HttpEvidence(
        url=response.url,
        method="GET",
        status_code=response.status_code,
        response_headers=dict(response.headers),
        response_time_ms=response.elapsed_ms,
    )


# ---------------------------------------------------------------------------
# TLS-001 — Target accessible over plain HTTP
# ---------------------------------------------------------------------------


class PlainHttpTargetCheck(BaseCheck):
    check_id = "TLS-001"
    name = "Target accessible over plain HTTP"
    description = (
        "Checks whether the scan target URL itself uses the http:// scheme. "
        "HTTP transmits data in plaintext, allowing network attackers to observe "
        "and modify traffic."
    )

    def run(self, response: HttpResponse) -> list[Finding]:
        if response.url.startswith("https://"):
            return []
        if response.status_code not in (200, 201, 204):
            return []

        return [
            Finding(
                check_id=self.check_id,
                title="Target accessible over plain HTTP (no TLS)",
                description=(
                    f"The URL '{response.url}' is served over plain HTTP. All data — "
                    "including session cookies, form submissions, and authentication "
                    "credentials — is transmitted in cleartext. Any network observer "
                    "with access to the traffic path can intercept and modify it."
                ),
                severity=Severity.high,
                confidence=Confidence.confirmed,
                detection_method=DetectionMethod.passive_tls,
                affected_url=response.url,
                affected_component="Transport protocol",
                owasp=_OWASP_A04,
                cwe_ids=[319, 311],
                evidence=Evidence(
                    summary="Response was served over plain HTTP (no TLS).",
                    http=_http_evidence(response),
                    observed_value="http://",
                    expected_value="https://",
                ),
                remediation=(
                    "Deploy a valid TLS certificate and configure the server to:\n"
                    "1. Serve all content exclusively over HTTPS.\n"
                    "2. Redirect all HTTP requests to the equivalent HTTPS URL with a 301.\n"
                    "3. Add a Strict-Transport-Security header with a suitable max-age.\n"
                    "Obtain a free certificate from Let's Encrypt (https://letsencrypt.org)."
                ),
                references=[
                    "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
                    "https://letsencrypt.org",
                    "https://www.ssllabs.com/ssltest/",
                ],
                scanner_version=__version__,
            )
        ]


# ---------------------------------------------------------------------------
# TLS-002 — HTTP response does not redirect to HTTPS
# ---------------------------------------------------------------------------


class MissingHttpsRedirectCheck(BaseCheck):
    check_id = "TLS-002"
    name = "HTTP URL returns 200 without HTTPS redirect"
    description = (
        "Checks whether an HTTP URL returns a 200 response directly instead of "
        "redirecting to HTTPS. A properly secured site should redirect all HTTP "
        "requests to HTTPS with a 301 or 302 status code."
    )

    def run(self, response: HttpResponse) -> list[Finding]:
        # Only relevant for plain HTTP responses.
        if response.url.startswith("https://"):
            return []

        # If the response is a successful 200 (not a redirect), that means
        # this HTTP URL does NOT redirect to HTTPS.
        if response.status_code not in (200, 201):
            return []

        # If the redirect_chain is non-empty and ends at https://, it means
        # the final URL is already HTTPS — this check is not needed.
        if response.redirect_chain and response.url.startswith("https://"):
            return []

        return [
            Finding(
                check_id=self.check_id,
                title="HTTP URL does not redirect to HTTPS",
                description=(
                    f"The URL '{response.url}' responds with HTTP {response.status_code} "
                    "over plain HTTP without redirecting to HTTPS. Visitors who access this "
                    "URL are not automatically upgraded to a secure connection. Combined with "
                    "missing HSTS, this means users may remain on HTTP indefinitely."
                ),
                severity=Severity.high,
                confidence=Confidence.confirmed,
                detection_method=DetectionMethod.passive_tls,
                affected_url=response.url,
                affected_component="HTTP-to-HTTPS redirect",
                owasp=_OWASP_A04,
                cwe_ids=[319],
                evidence=Evidence(
                    summary=(
                        f"HTTP {response.status_code} returned directly without HTTPS redirect."
                    ),
                    http=_http_evidence(response),
                    observed_value=f"HTTP {response.status_code} (no redirect to HTTPS)",
                    expected_value="HTTP 301 → https://",
                ),
                remediation=(
                    "Configure your web server to redirect all HTTP requests to HTTPS:\n"
                    "  # Nginx\n"
                    "  return 301 https://$host$request_uri;\n\n"
                    "  # Apache\n"
                    "  RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]\n\n"
                    "Then add Strict-Transport-Security to prevent future HTTP access."
                ),
                references=[
                    "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
                    "https://developer.mozilla.org/en-US/docs/Web/HTTP/Redirections",
                ],
                scanner_version=__version__,
            )
        ]


# ---------------------------------------------------------------------------
# TLS-003 — Sensitive page served over HTTP
# ---------------------------------------------------------------------------


class SensitivePlainHttpPageCheck(BaseCheck):
    check_id = "TLS-003"
    name = "Sensitive page served over plain HTTP"
    description = (
        "Checks whether pages at sensitive paths (login, account, payment, admin) "
        "are served over plain HTTP. These pages are higher priority for TLS enforcement "
        "because they handle credentials and sensitive personal data."
    )

    def run(self, response: HttpResponse) -> list[Finding]:
        if response.url.startswith("https://"):
            return []
        if response.status_code not in (200, 201):
            return []

        # Match against sensitive path prefixes (case-insensitive).
        from urllib.parse import urlparse

        parsed_path = urlparse(response.url).path.lower()
        matched_path = None
        for path in _SENSITIVE_PATHS:
            if parsed_path == path.rstrip("/") or parsed_path.startswith(path):
                matched_path = path
                break

        if matched_path is None:
            return []

        return [
            Finding(
                check_id=self.check_id,
                title=f"Sensitive path '{matched_path}' served over plain HTTP",
                description=(
                    f"The page at '{response.url}' is served over plain HTTP and matches "
                    f"a sensitive path pattern ('{matched_path}'). Pages handling authentication, "
                    "personal data, or financial transactions are high-value targets for "
                    "network interception and credential theft."
                ),
                severity=Severity.critical,
                confidence=Confidence.probable,
                detection_method=DetectionMethod.passive_tls,
                affected_url=response.url,
                affected_component=f"Sensitive path: {matched_path}",
                owasp=_OWASP_A04,
                cwe_ids=[319, 311, 522],
                evidence=Evidence(
                    summary=(f"Path '{matched_path}' response served over HTTP without TLS."),
                    http=_http_evidence(response),
                    observed_value=f"http:// scheme on path '{matched_path}'",
                    expected_value="https:// scheme required for all sensitive paths",
                ),
                remediation=(
                    "Migrate all sensitive paths to HTTPS immediately:\n"
                    "1. Obtain and install a valid TLS certificate.\n"
                    "2. Configure the server to redirect HTTP to HTTPS.\n"
                    "3. Update all internal links and form action URLs to use https://.\n"
                    "4. Add HSTS to prevent browsers from making HTTP requests in future."
                ),
                references=[
                    "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
                    "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/09-Testing_for_Weak_Cryptography/01-Testing_for_Weak_Transport_Layer_Security",
                ],
                false_positive_notes=(
                    "Path matching is heuristic — a path starting with '/login' is not guaranteed "
                    "to contain a credential form. Verify manually. Confidence is PROBABLE rather "
                    "than CONFIRMED for this reason."
                ),
                scanner_version=__version__,
            )
        ]


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------

ALL_TLS_CHECKS: list[BaseCheck] = [
    PlainHttpTargetCheck(),
    MissingHttpsRedirectCheck(),
    SensitivePlainHttpPageCheck(),
]
