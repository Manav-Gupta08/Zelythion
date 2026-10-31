"""
Information disclosure checks — OWASP A02:2025 Security Misconfiguration.

Checks implemented:
  DSC-001  Directory listing indicator in response body
  DSC-002  Verbose error page disclosure (stack traces, framework info)
  DSC-003  X-Powered-By / X-AspNet-Version header disclosure
  DSC-004  Mixed-content indicator (HTTP resources on HTTPS page)

Coverage notes:
- All checks are PASSIVE — they inspect response headers and body text only.
- DSC-001 uses heuristics to detect directory listing patterns. It may fire
  on custom-styled file browser pages that mimic standard server output.
- DSC-002 looks for common stack trace and framework error patterns in HTML.
  It will not detect error pages that have been styled to hide the trace.
- DSC-003 is triggered by any non-empty X-Powered-By or related disclosure
  header. Some headers reveal technology but no version — confidence is lower.
- DSC-004 checks for http:// references in inline styles and HTML attributes
  on HTTPS pages. It is a body heuristic and may miss lazily-loaded content.

False-positive conditions:
- DSC-001: Pages with 'Index of' in the title for legitimate reasons.
- DSC-002: Developers may intentionally show errors on staging environments.
- DSC-004: References to http:// in documentation or code samples within
  the page body are not actual mixed-content issues.

References:
  https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/
  https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content
  https://cwe.mitre.org/data/definitions/200.html
"""

from __future__ import annotations

import logging
import re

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

_OWASP_A02 = OWASPMapping(
    edition="2025",
    category_id="A02",
    category_name="Security Misconfiguration",
)

_OWASP_A04 = OWASPMapping(
    edition="2025",
    category_id="A04",
    category_name="Cryptographic Failures",
)

# Patterns indicative of a web server directory listing.
_DIR_LISTING_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"<title>Index of /", re.IGNORECASE),
    re.compile(r"<h1>Index of /", re.IGNORECASE),
    # Apache/Nginx standard listing patterns
    re.compile(r"<a href=\"\.\./\">\.\./</a>", re.IGNORECASE),
    re.compile(r"Parent Directory</a>", re.IGNORECASE),
]

# Patterns in HTML body that suggest a verbose error/stack trace is exposed.
_ERROR_DISCLOSURE_PATTERNS: list[re.Pattern[str]] = [
    # Python tracebacks
    re.compile(r"Traceback \(most recent call last\)", re.IGNORECASE),
    # Java/Spring stack traces
    re.compile(r"at (com|org|net|java|javax)\.[a-zA-Z.]+\(\w+\.java:\d+\)", re.IGNORECASE),
    # PHP fatal errors
    re.compile(r"Fatal error:", re.IGNORECASE),
    re.compile(r"Warning: .+ on line \d+", re.IGNORECASE),
    # Django debug page
    re.compile(r"Django Version:", re.IGNORECASE),
    re.compile(r"Exception Type:", re.IGNORECASE),
    # Rails error page
    re.compile(r"Application Trace", re.IGNORECASE),
    # ASP.NET yellow screen
    re.compile(r"Server Error in '.*' Application", re.IGNORECASE),
    re.compile(r"Stack Trace:", re.IGNORECASE),
    # Generic SQL error exposure
    re.compile(r"(SQL syntax|mysql_fetch|ORA-\d{5}|pg_query|SQLiteException)", re.IGNORECASE),
]

# Response headers that disclose server-side technology.
_DISCLOSURE_HEADERS: list[tuple[str, str]] = [
    ("x-powered-by", "X-Powered-By"),
    ("x-aspnet-version", "X-AspNet-Version"),
    ("x-aspnetmvc-version", "X-AspNetMvc-Version"),
    ("x-drupal-cache", "X-Drupal-Cache"),
    ("x-generator", "X-Generator"),
    ("x-wordpress-theme", "X-WordPress-Theme"),
]

# Pattern for http:// references in HTTPS page body (mixed-content indicator).
# Only matches src/href/action attributes, not text content.
_MIXED_CONTENT_PATTERN = re.compile(
    r'(?:src|href|action|url)\s*=\s*["\']http://[^"\']+["\']',
    re.IGNORECASE,
)


def _http_evidence(response: HttpResponse) -> HttpEvidence:
    return HttpEvidence(
        url=response.url,
        method="GET",
        status_code=response.status_code,
        response_headers=dict(response.headers),
        response_time_ms=response.elapsed_ms,
    )


def _is_html(response: HttpResponse) -> bool:
    return "text/html" in response.content_type


# ---------------------------------------------------------------------------
# DSC-001 — Directory listing
# ---------------------------------------------------------------------------


class DirectoryListingCheck(BaseCheck):
    check_id = "DSC-001"
    name = "Directory listing exposed"
    description = (
        "Checks whether the response body contains indicators of an enabled web server "
        "directory listing, which may expose filenames, configuration files, and backup "
        "files to unauthenticated visitors."
    )

    def run(self, response: HttpResponse) -> list[Finding]:
        if response.status_code != 200:
            return []
        if not _is_html(response):
            return []

        body_text = response.text
        matched = None
        for pattern in _DIR_LISTING_PATTERNS:
            m = pattern.search(body_text)
            if m:
                matched = m.group(0)[:200]
                break

        if matched is None:
            return []

        return [
            Finding(
                check_id=self.check_id,
                title="Web server directory listing is enabled",
                description=(
                    f"The response at '{response.url}' contains indicators of an active web "
                    "server directory listing. When directory listing is enabled, any visitor "
                    "can browse the contents of directories that lack an index file. This may "
                    "expose backup files, configuration files, source code, credentials, and "
                    "other sensitive data."
                ),
                severity=Severity.medium,
                confidence=Confidence.probable,
                detection_method=DetectionMethod.passive_body,
                affected_url=response.url,
                affected_component="Directory listing",
                owasp=_OWASP_A02,
                cwe_ids=[548, 200],
                evidence=Evidence(
                    summary="Response body contains directory listing indicators.",
                    http=_http_evidence(response),
                    observed_value=matched,
                    expected_value="(no directory listing in response)",
                ),
                remediation=(
                    "Disable directory listing on your web server:\n"
                    "  Apache: Add 'Options -Indexes' to the relevant Directory block.\n"
                    "  Nginx:  Add 'autoindex off;' to the relevant location block.\n"
                    "  IIS:    Disable 'Directory Browsing' in site settings.\n"
                    "Additionally, create an index file or return a 403 for directory paths."
                ),
                references=[
                    "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/09-Test_File_Permission",
                    "https://cwe.mitre.org/data/definitions/548.html",
                ],
                false_positive_notes=(
                    "This check matches common directory listing HTML patterns. Pages that "
                    "intentionally display 'Index of' in their title will produce a "
                    "false positive. Confidence is PROBABLE — verify manually."
                ),
                scanner_version=__version__,
            )
        ]


# ---------------------------------------------------------------------------
# DSC-002 — Verbose error disclosure
# ---------------------------------------------------------------------------


class VerboseErrorDisclosureCheck(BaseCheck):
    check_id = "DSC-002"
    name = "Verbose error page or stack trace exposed"
    description = (
        "Checks whether the response body contains stack traces, framework debug pages, "
        "or detailed error messages that disclose internal application structure to attackers."
    )

    def run(self, response: HttpResponse) -> list[Finding]:
        # Error pages are usually 4xx/5xx; also check 200 (some apps return errors with 200).
        if response.status_code not in (200, 400, 404, 500, 501, 502, 503):
            return []
        if not _is_html(response):
            return []

        body_text = response.text[:50_000]  # Limit search scope for performance.
        matched_text = None
        for pattern in _ERROR_DISCLOSURE_PATTERNS:
            m = pattern.search(body_text)
            if m:
                matched_text = m.group(0)[:200]
                break

        if matched_text is None:
            return []

        return [
            Finding(
                check_id=self.check_id,
                title="Verbose error page or stack trace exposed",
                description=(
                    f"The response at '{response.url}' contains a verbose error message or "
                    "stack trace. Detailed error output discloses internal application structure, "
                    "file paths, library versions, and database query details. This information "
                    "significantly aids targeted exploitation of other vulnerabilities."
                ),
                severity=Severity.medium,
                confidence=Confidence.probable,
                detection_method=DetectionMethod.passive_body,
                affected_url=response.url,
                affected_component="Error handling",
                owasp=_OWASP_A02,
                cwe_ids=[209, 200],
                evidence=Evidence(
                    summary="Response body contains stack trace or verbose error indicators.",
                    http=_http_evidence(response),
                    observed_value=matched_text,
                    expected_value="(generic error page with no internal details)",
                ),
                remediation=(
                    "Configure your application and framework to suppress detailed error output:\n"
                    "  Django:  Set DEBUG = False in production.\n"
                    "  Rails:   Set config.consider_all_requests_local = false.\n"
                    "  PHP:     Set display_errors = Off; log_errors = On.\n"
                    "  Spring:  Configure a custom /error endpoint.\n"
                    "Return a generic error page to users while logging full details server-side."
                ),
                references=[
                    "https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html",
                    "https://cwe.mitre.org/data/definitions/209.html",
                ],
                false_positive_notes=(
                    "Documentation pages and developer tutorials may include error message "
                    "examples in their content, triggering this check. Confidence is PROBABLE."
                ),
                scanner_version=__version__,
            )
        ]


# ---------------------------------------------------------------------------
# DSC-003 — Technology disclosure headers
# ---------------------------------------------------------------------------


class TechnologyDisclosureHeaderCheck(BaseCheck):
    check_id = "DSC-003"
    name = "Server technology disclosed in response headers"
    description = (
        "Checks for response headers that disclose server-side technology names and versions "
        "(X-Powered-By, X-AspNet-Version, etc.), which provide attackers with a roadmap for "
        "targeted exploitation."
    )

    def run(self, response: HttpResponse) -> list[Finding]:
        findings = []

        for header_key, header_display in _DISCLOSURE_HEADERS:
            value = response.header(header_key)
            if not value or value == "[REDACTED]":
                continue

            findings.append(
                Finding(
                    check_id=self.check_id,
                    title=f"Technology disclosed via '{header_display}' header",
                    description=(
                        f"The response includes the '{header_display}' header with value: "
                        f"'{value}'. This header reveals the server-side technology stack, "
                        "helping attackers identify known vulnerabilities specific to that "
                        "version and platform."
                    ),
                    severity=Severity.info,
                    confidence=Confidence.confirmed,
                    detection_method=DetectionMethod.passive_header,
                    affected_url=response.url,
                    affected_component=header_display,
                    owasp=_OWASP_A02,
                    cwe_ids=[200, 16],
                    evidence=Evidence(
                        summary=f"'{header_display}' header reveals technology: '{value}'.",
                        http=_http_evidence(response),
                        observed_value=f"{header_display}: {value}",
                        expected_value=f"('{header_display}' header absent or suppressed)",
                    ),
                    remediation=(
                        "Configure your server to suppress or remove the "
                        f"'{header_display}' header:\n"
                        "  PHP:       Set expose_php = Off in php.ini\n"
                        '  ASP.NET:   httpRuntime enableVersionHeader="false"\n'
                        "  IIS:       Use URL Rewrite or custom headers to remove it.\n"
                        "  Node/Express: app.disable('x-powered-by') or use helmet.js\n"
                        "  Generic:   Use a reverse proxy (Nginx/Caddy) to strip headers."
                    ),
                    references=[
                        "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/08-Fingerprint_Web_Application_Framework",
                        "https://cwe.mitre.org/data/definitions/200.html",
                    ],
                    scanner_version=__version__,
                )
            )

        return findings


# ---------------------------------------------------------------------------
# DSC-004 — Mixed content
# ---------------------------------------------------------------------------


class MixedContentCheck(BaseCheck):
    check_id = "DSC-004"
    name = "Mixed content — HTTP resources on HTTPS page"
    description = (
        "Checks whether an HTTPS page references HTTP resources via src, href, or action "
        "attributes. Mixed content degrades transport security because some resources are "
        "loaded without TLS encryption."
    )

    def run(self, response: HttpResponse) -> list[Finding]:
        if not response.url.startswith("https://"):
            return []
        if response.status_code != 200:
            return []
        if not _is_html(response):
            return []

        body_text = response.text[:100_000]  # Reasonable search window.
        matches = _MIXED_CONTENT_PATTERN.findall(body_text)

        if not matches:
            return []

        # Deduplicate and limit to first 5 examples.
        unique_matches = list(dict.fromkeys(matches))[:5]
        excerpt = "; ".join(unique_matches[:3])

        return [
            Finding(
                check_id=self.check_id,
                title="HTTPS page loads resources over plain HTTP (mixed content)",
                description=(
                    f"The HTTPS page at '{response.url}' references {len(unique_matches)} "
                    "resource(s) via http:// URLs. Modern browsers block or warn on mixed "
                    "content because HTTP resources are loaded without TLS protection, "
                    "allowing a network attacker to modify them in transit (e.g., inject "
                    "malicious scripts into an otherwise HTTPS page)."
                ),
                severity=Severity.medium,
                confidence=Confidence.probable,
                detection_method=DetectionMethod.passive_body,
                affected_url=response.url,
                affected_component="Mixed content references",
                owasp=_OWASP_A04,
                cwe_ids=[319, 829],
                evidence=Evidence(
                    summary=(
                        f"Found {len(unique_matches)} HTTP resource reference(s) on HTTPS page."
                    ),
                    http=_http_evidence(response),
                    observed_value=excerpt[:500],
                    expected_value="(all resources loaded over https://)",
                ),
                remediation=(
                    "Replace all http:// references with https:// in your templates and code.\n"
                    "Use protocol-relative URLs (//example.com/resource) where cross-protocol "
                    "support is needed. Enable 'upgrade-insecure-requests' in your CSP:\n"
                    "  Content-Security-Policy: upgrade-insecure-requests\n"
                    "Also configure your CDN or asset pipeline to enforce HTTPS URLs."
                ),
                references=[
                    "https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content",
                    "https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP#upgrade_insecure_requests",
                ],
                false_positive_notes=(
                    "This check scans HTML body text for http:// in attribute values. "
                    "Documentation examples, code samples, and data attributes containing URLs "
                    "may trigger false positives. Confidence is PROBABLE — verify in DevTools."
                ),
                scanner_version=__version__,
            )
        ]


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------

ALL_DISCLOSURE_CHECKS: list[BaseCheck] = [
    DirectoryListingCheck(),
    VerboseErrorDisclosureCheck(),
    TechnologyDisclosureHeaderCheck(),
    MixedContentCheck(),
]
