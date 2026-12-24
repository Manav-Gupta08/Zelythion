"""
Transport security checks.

Checks implemented:
  TLS-001  Target accessible over plain HTTP (no HTTPS)
  TLS-002  HTTP response does not redirect to HTTPS
  TLS-003  Sensitive page served over HTTP (login, account, checkout paths)
  TLS-004  TLS certificate expires soon

Coverage notes:
- All checks are passive. They inspect the URL, the response, and the TLS
  connection it arrived on.
- For HTTPS targets, TLS-001 and TLS-002 also run against the plain HTTP front
  page of the same host.
- An expired, self-signed, or mismatched certificate fails verification. It
  stops the scan with a TLS error instead of producing a finding.
- Cipher suites and protocol support are not enumerated. Use a dedicated tool
  such as testssl.sh for that.

False-positive conditions:
- TLS-002: Not all HTTP 200 responses are security risks. Static assets at
  http:// are less sensitive than login pages.
- TLS-003: Path matching is heuristic. The path '/login' in a URL does not
  guarantee it contains an actual credential form.
- TLS-004: Automated renewal may be scheduled for the last days of validity.

References:
  https://owasp.org/Top10/2025/A04_2025-Cryptographic_Failures/
  https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html
  https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security
"""

from __future__ import annotations

import math
import urllib.parse
from datetime import UTC, datetime

from zelythion.checks.base import OWASP_A04, BaseCheck
from zelythion.http_client import HttpResponse
from zelythion.models import Confidence, DetectionMethod, Finding, Severity

# Names that suggest credentials or payments wherever they appear in a path.
_CREDENTIAL_SEGMENTS: frozenset[str] = frozenset(
    {
        "checkout",
        "login",
        "password",
        "payment",
        "register",
        "sign-in",
        "sign-up",
        "signin",
        "signup",
        "wp-login",
    }
)

# Names that suggest a sensitive area when they are the first path segment.
_SENSITIVE_AREAS: frozenset[str] = _CREDENTIAL_SEGMENTS | {
    "account",
    "admin",
    "api",
    "auth",
    "dashboard",
    "oauth",
    "pay",
    "profile",
    "secure",
    "session",
    "settings",
    "wp-admin",
}

_EXPIRY_WARNING_DAYS = 14
_EXPIRY_URGENT_DAYS = 3


class PlainHttpTargetCheck(BaseCheck):
    check_id = "TLS-001"
    name = "Target accessible over plain HTTP"
    description = (
        "Checks whether pages are served over the http:// scheme. "
        "HTTP transmits data in plaintext, allowing network attackers to observe "
        "and modify traffic."
    )
    owasp = OWASP_A04
    detection_method = DetectionMethod.passive_tls
    runs_on_http_probe = True

    def run(self, response: HttpResponse) -> list[Finding]:
        if response.is_https or response.status_code not in (200, 201, 204):
            return []

        return [
            self._finding(
                response,
                title="Target accessible over plain HTTP (no TLS)",
                description=(
                    f"The URL '{response.url}' is served over plain HTTP. All data, "
                    "including session cookies, form submissions, and authentication "
                    "credentials, is transmitted in cleartext. Any network observer "
                    "with access to the traffic path can intercept and modify it."
                ),
                severity=Severity.high,
                component="Transport protocol",
                cwe_ids=[319, 311],
                summary="Response was served over plain HTTP (no TLS).",
                observed="http://",
                expected="https://",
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
            )
        ]


class MissingHttpsRedirectCheck(BaseCheck):
    check_id = "TLS-002"
    name = "HTTP URL returns 200 without HTTPS redirect"
    description = (
        "Checks whether an HTTP URL returns a 200 response directly instead of "
        "redirecting to HTTPS. A properly secured site should redirect all HTTP "
        "requests to HTTPS with a permanent redirect."
    )
    owasp = OWASP_A04
    detection_method = DetectionMethod.passive_tls
    runs_on_http_probe = True

    def run(self, response: HttpResponse) -> list[Finding]:
        if response.is_https or response.status_code not in (200, 201):
            return []

        return [
            self._finding(
                response,
                title="HTTP URL does not redirect to HTTPS",
                description=(
                    f"The URL '{response.url}' responds with HTTP {response.status_code} "
                    "over plain HTTP without redirecting to HTTPS. Visitors who access this "
                    "URL are not automatically upgraded to a secure connection. Combined with "
                    "missing HSTS, this means users may remain on HTTP indefinitely."
                ),
                severity=Severity.high,
                component="HTTP-to-HTTPS redirect",
                cwe_ids=[319],
                summary=f"HTTP {response.status_code} returned directly without HTTPS redirect.",
                observed=f"HTTP {response.status_code} (no redirect to HTTPS)",
                expected="HTTP 301 with Location: https://...",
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
            )
        ]


class SensitivePlainHttpPageCheck(BaseCheck):
    check_id = "TLS-003"
    name = "Sensitive page served over plain HTTP"
    description = (
        "Checks whether pages at sensitive paths (login, account, payment, admin) "
        "are served over plain HTTP. These pages are higher priority for TLS enforcement "
        "because they handle credentials and sensitive personal data."
    )
    owasp = OWASP_A04
    detection_method = DetectionMethod.passive_tls

    def run(self, response: HttpResponse) -> list[Finding]:
        if response.is_https or response.status_code not in (200, 201):
            return []
        name = _sensitive_path_name(response.url)
        if name is None:
            return []

        return [
            self._finding(
                response,
                title=f"Sensitive path '{name}' served over plain HTTP",
                description=(
                    f"The page at '{response.url}' is served over plain HTTP and its path "
                    f"contains '{name}'. Pages handling authentication, personal data, or "
                    "financial transactions are high-value targets for network interception "
                    "and credential theft."
                ),
                severity=Severity.critical,
                confidence=Confidence.probable,
                component=f"Sensitive path: {name}",
                cwe_ids=[319, 311, 522],
                summary=f"Path containing '{name}' was served over HTTP without TLS.",
                observed=f"http:// scheme on a '{name}' path",
                expected="https:// scheme required for all sensitive paths",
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
                    "Path matching is heuristic: a path containing 'login' is not guaranteed "
                    "to hold a credential form. Verify manually. Confidence is PROBABLE rather "
                    "than CONFIRMED for this reason."
                ),
            )
        ]


def _sensitive_path_name(url: str) -> str | None:
    """
    Return the path segment that marks a URL as sensitive, or None.

    Whole segments are compared, without file extensions, so that /login.php
    matches 'login' but /authors does not match 'auth'.
    """
    path = urllib.parse.urlparse(url).path.lower()
    segments = [segment.split(".")[0] for segment in path.split("/") if segment]
    if segments and segments[0] in _SENSITIVE_AREAS:
        return segments[0]
    return next((segment for segment in segments if segment in _CREDENTIAL_SEGMENTS), None)


class CertificateExpiryCheck(BaseCheck):
    check_id = "TLS-004"
    name = "TLS certificate expires soon"
    description = (
        "Checks whether the server's TLS certificate is close to its expiry date. Once it "
        "expires, browsers block access to the site with a security warning."
    )
    owasp = OWASP_A04
    detection_method = DetectionMethod.passive_tls

    def run(self, response: HttpResponse) -> list[Finding]:
        expires_at = response.tls.certificate_expires_at if response.tls else None
        if expires_at is None:
            return []
        remaining = expires_at - datetime.now(tz=UTC)
        days = max(0, math.ceil(remaining.total_seconds() / 86400))
        if days > _EXPIRY_WARNING_DAYS:
            return []

        return [
            self._finding(
                response,
                title="TLS certificate expires soon",
                description=(
                    f"The TLS certificate expires within {days} day(s). When it does, browsers "
                    "and API clients will refuse to connect, and users who click through the "
                    "warning can no longer tell the real site from an interception attempt."
                ),
                severity=Severity.medium if days <= _EXPIRY_URGENT_DAYS else Severity.low,
                component="TLS certificate",
                cwe_ids=[298],
                summary=f"The certificate is valid until {expires_at:%Y-%m-%d %H:%M} UTC.",
                observed=f"Expires {expires_at:%Y-%m-%d}",
                expected=f"More than {_EXPIRY_WARNING_DAYS} days of remaining validity",
                remediation=(
                    "Renew the certificate now, and automate renewal with an ACME client "
                    "such as Certbot or your hosting provider's managed certificates.\n"
                    "Monitor expiry dates separately, so that a failed renewal is noticed."
                ),
                references=[
                    "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
                    "https://letsencrypt.org/docs/integration-guide/#when-to-renew",
                ],
                false_positive_notes=(
                    "Short-lived certificates that renew automatically in their last days "
                    "will trigger this check during normal operation."
                ),
            )
        ]


ALL_TLS_CHECKS: list[BaseCheck] = [
    PlainHttpTargetCheck(),
    MissingHttpsRedirectCheck(),
    SensitivePlainHttpPageCheck(),
    CertificateExpiryCheck(),
]
