"""
Security header checks.

Checks implemented:
  HDR-001  Missing Content-Security-Policy
  HDR-002  Missing X-Content-Type-Options
  HDR-003  Missing X-Frame-Options (or equivalent CSP frame-ancestors)
  HDR-004  Missing or disabled Strict-Transport-Security (HSTS)
  HDR-005  Missing Referrer-Policy, or one that exposes full URLs
  HDR-006  Missing or invalid Permissions-Policy
  HDR-007  Server header version disclosure

Coverage notes:
- All checks are passive. They inspect response headers, plus <meta> tags that have
  the same effect.
- Header values are read the way browsers read them. A header that browsers ignore
  counts as missing.
- Page-level headers are only expected on successfully served HTML. A 404 page
  missing CSP is significantly lower priority.
- HSTS is only checked on HTTPS responses, because browsers ignore it on HTTP.
- Severity is assigned conservatively. A missing header is not a confirmed
  exploit; it is a defence-in-depth gap.
- Confidence is CONFIRMED because the absence of a header is an objective,
  unambiguous observation.

False-positive conditions:
- Intermediate proxies may add or strip headers. Results reflect what the
  scanner observed, not necessarily the origin configuration.

References:
  https://owasp.org/www-project-secure-headers/
  https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers
  https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html
"""

from __future__ import annotations

import re

from zelythion.checks.base import OWASP_A02, OWASP_A04, BaseCheck, is_html_page
from zelythion.checks.csp import allows_any_host, header_policies
from zelythion.http_client import HttpResponse
from zelythion.models import DetectionMethod, Finding, Severity

_ABSENT = "(header absent)"

_FRAME_OPTIONS = frozenset({"deny", "sameorigin"})

_LEAKY_REFERRER_POLICIES = frozenset({"no-referrer-when-downgrade", "unsafe-url"})
_REFERRER_POLICIES = _LEAKY_REFERRER_POLICIES | {
    "no-referrer",
    "origin",
    "origin-when-cross-origin",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
}
# Old names that still work in <meta> tags.
_OLD_REFERRER_POLICIES = {
    "always": "unsafe-url",
    "default": "strict-origin-when-cross-origin",
    "never": "no-referrer",
    "origin-when-crossorigin": "origin-when-cross-origin",
}

# A structured header field of the dictionary type (RFC 9651), such as "camera=(), usb=(self)".
# Spaces are matched without backtracking, so that hostile headers cannot slow a scan down.
_KEY = r"[a-z*][a-z0-9_.*-]*"
_BARE_ITEM = (
    r"(?:[A-Za-z*][\w:/!#$%&'*+.^`|~-]*"  # Token
    r"|\"(?:[ !#-\[\]-~]|\\[\"\\])*\""  # String
    r"|-?\d+(?:\.\d+)?|\?[01]|:[A-Za-z0-9+/=]*:)"  # Number, boolean, and binary data
)
_PARAMETERS = rf"(?:; *{_KEY}(?:={_BARE_ITEM})?)*"
_ITEM = _BARE_ITEM + _PARAMETERS
_MEMBER = rf"{_KEY}(?:=(?:\( *+(?:{_ITEM}(?: ++{_ITEM})*+)? *+\)|{_BARE_ITEM}))?{_PARAMETERS}"
_DICTIONARY_RE = re.compile(rf" *{_MEMBER}(?:[ \t]*,[ \t]*{_MEMBER})* *", re.ASCII)
_HSTS_MAX_AGE_RE = re.compile(r"(?:^|;)\s*max-age\s*=\s*\"?(\d{1,18})", re.IGNORECASE)

# A product token with a version, e.g. "nginx/1.18.0", or a known server name
# followed by a version after a space.
_VERSION_RE = re.compile(
    r"\b[a-z][\w-]*/v?\d[\w.]*|\b(?:apache|nginx|iis|lighttpd|caddy)\s+\d[\d.]*",
    re.IGNORECASE,
)


class MissingCSPCheck(BaseCheck):
    check_id = "HDR-001"
    name = "Missing Content-Security-Policy"
    description = (
        "Checks whether the page declares a Content-Security-Policy. "
        "Without CSP, browsers apply no restrictions on resource origins, "
        "increasing XSS exploitability."
    )
    owasp = OWASP_A02
    detection_method = DetectionMethod.passive_header

    def run(self, response: HttpResponse) -> list[Finding]:
        if not is_html_page(response):
            return []
        if response.header("content-security-policy") is not None or response.page.has_meta_csp:
            return []

        return [
            self._finding(
                response,
                title="Missing Content-Security-Policy header",
                description=(
                    "The response does not include a Content-Security-Policy (CSP) header. "
                    "CSP is a browser security mechanism that helps mitigate cross-site scripting "
                    "(XSS) attacks by allowing the server to declare which content sources "
                    "browsers should consider legitimate. Without a CSP, browsers impose no "
                    "restrictions on resource loading, making XSS exploits more impactful."
                ),
                severity=Severity.medium,
                component="Content-Security-Policy",
                cwe_ids=[693, 1021],
                summary="Content-Security-Policy header is absent from the response.",
                observed=_ABSENT,
                expected="Content-Security-Policy: default-src 'self'; ...",
                remediation=(
                    "Add a Content-Security-Policy header to all HTML responses. "
                    "Start with a strict policy:\n"
                    "  Content-Security-Policy: default-src 'self'\n"
                    "Use 'Content-Security-Policy-Report-Only' to test without enforcement first. "
                    "Avoid 'unsafe-inline' and 'unsafe-eval' in production policies."
                ),
                references=[
                    "https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP",
                    "https://csp.withgoogle.com/docs/strict-csp.html",
                    "https://owasp.org/www-project-secure-headers/#content-security-policy",
                ],
                false_positive_notes=(
                    "This check may fire on pages served through CDNs or reverse proxies "
                    "that strip headers. Verify at the origin server."
                ),
            )
        ]


class MissingXContentTypeOptionsCheck(BaseCheck):
    check_id = "HDR-002"
    name = "Missing X-Content-Type-Options"
    description = (
        "Checks whether the response includes 'X-Content-Type-Options: nosniff'. "
        "Without it, browsers may MIME-sniff responses and execute uploaded files "
        "as scripts."
    )
    owasp = OWASP_A02
    detection_method = DetectionMethod.passive_header

    def run(self, response: HttpResponse) -> list[Finding]:
        if response.status_code not in (200, 201):
            return []
        value = response.header("x-content-type-options")
        # Browsers look only at the first value.
        if value is not None and value.split(",")[0].strip().lower() == "nosniff":
            return []

        return [
            self._finding(
                response,
                title="Missing or incorrect X-Content-Type-Options header",
                description=(
                    "The response is missing 'X-Content-Type-Options: nosniff' or the header "
                    "is present with an incorrect value. Without this header, browsers may "
                    "MIME-sniff the response and treat a file uploaded as text/plain as "
                    "text/html, enabling script injection via file upload features."
                ),
                severity=Severity.low,
                component="X-Content-Type-Options",
                cwe_ids=[693],
                summary="X-Content-Type-Options: nosniff is absent or incorrectly set.",
                observed=value or _ABSENT,
                expected="X-Content-Type-Options: nosniff",
                remediation=(
                    "Add the following header to all responses:\n"
                    "  X-Content-Type-Options: nosniff\n"
                    "This is a one-line change in most web server and framework configurations."
                ),
                references=[
                    "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options",
                    "https://owasp.org/www-project-secure-headers/#x-content-type-options",
                ],
            )
        ]


def _forbids_framing(frame_options: str) -> bool:
    """
    Return True if an X-Frame-Options header limits who can embed the page.

    Browsers ignore unknown values, including the obsolete ALLOW-FROM. If several
    values contradict each other, they do not show the page in a frame at all.
    """
    values = {value.strip().lower() for value in frame_options.split(",")}
    if len(values) == 1:
        return values <= _FRAME_OPTIONS
    return not values.isdisjoint({*_FRAME_OPTIONS, "allowall"})


class MissingXFrameOptionsCheck(BaseCheck):
    check_id = "HDR-003"
    name = "Missing X-Frame-Options"
    description = (
        "Checks whether the response includes a valid X-Frame-Options header or a CSP "
        "frame-ancestors directive to prevent clickjacking."
    )
    owasp = OWASP_A02
    detection_method = DetectionMethod.passive_header

    def run(self, response: HttpResponse) -> list[Finding]:
        if not is_html_page(response):
            return []
        ancestors = [
            policy.directives["frame-ancestors"]
            for policy in header_policies(response)
            if "frame-ancestors" in policy.directives
        ]
        if any(not allows_any_host(sources) for sources in ancestors):
            return []
        # Browsers ignore the whole header if a policy has frame-ancestors.
        value = response.header("x-frame-options")
        if ancestors:
            value = f"{value or '(absent)'}, overridden by frame-ancestors that allow any site"
        elif value is not None and _forbids_framing(value):
            return []

        return [
            self._finding(
                response,
                title="Missing clickjacking protection (X-Frame-Options / CSP frame-ancestors)",
                description=(
                    "The response has neither a valid X-Frame-Options header nor a CSP "
                    "frame-ancestors directive that limits who can embed it. As a result, the page "
                    "can be shown in an iframe on an attacker's site for clickjacking attacks, "
                    "where users are tricked into clicking UI elements they cannot see."
                ),
                severity=Severity.medium,
                component="X-Frame-Options",
                cwe_ids=[1021],
                summary=(
                    "The frame-ancestors directive of the CSP allows any site."
                    if ancestors
                    else "X-Frame-Options is absent or invalid, and CSP has no frame-ancestors."
                ),
                observed=f"X-Frame-Options: {value}" if value else _ABSENT,
                expected="X-Frame-Options: DENY  or  CSP: frame-ancestors 'none'",
                remediation=(
                    "Add one of the following to all HTML responses:\n"
                    "  X-Frame-Options: DENY\n"
                    "  X-Frame-Options: SAMEORIGIN\n"
                    "Or use the modern CSP equivalent:\n"
                    "  Content-Security-Policy: frame-ancestors 'none'\n"
                    "Prefer the CSP approach for new deployments."
                ),
                references=[
                    "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options",
                    "https://owasp.org/www-community/attacks/Clickjacking",
                    "https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html",
                ],
            )
        ]


def enables_hsts(response: HttpResponse) -> bool:
    """Return True if the response has browsers use HTTPS for its host from now on."""
    max_age = _HSTS_MAX_AGE_RE.search(response.header("strict-transport-security") or "")
    # max-age=0 tells browsers to forget the policy, and is required syntax.
    return response.is_https and max_age is not None and int(max_age.group(1)) > 0


class MissingHSTSCheck(BaseCheck):
    check_id = "HDR-004"
    name = "Missing Strict-Transport-Security (HSTS)"
    description = (
        "Checks whether HTTPS responses include an effective Strict-Transport-Security "
        "header to prevent protocol downgrade attacks."
    )
    owasp = OWASP_A04
    detection_method = DetectionMethod.passive_header

    def run(self, response: HttpResponse) -> list[Finding]:
        if not response.is_https or not is_html_page(response):
            return []
        if enables_hsts(response):
            return []
        value = response.header("strict-transport-security")

        return [
            self._finding(
                response,
                title="Missing Strict-Transport-Security (HSTS) header",
                description=(
                    "The HTTPS response does not include an effective Strict-Transport-Security "
                    "(HSTS) header. Without HSTS, browsers will not automatically upgrade future "
                    "requests to HTTPS, leaving users vulnerable to SSL stripping and "
                    "protocol downgrade attacks on subsequent visits."
                ),
                severity=Severity.medium,
                component="Strict-Transport-Security",
                cwe_ids=[319, 523],
                summary="Strict-Transport-Security is absent, or has no positive max-age.",
                observed=value or _ABSENT,
                expected="Strict-Transport-Security: max-age=31536000; includeSubDomains",
                remediation=(
                    "Add the Strict-Transport-Security header to all HTTPS responses:\n"
                    "  Strict-Transport-Security: max-age=31536000; includeSubDomains\n"
                    "Consider adding 'preload' and submitting to the HSTS preload list "
                    "at https://hstspreload.org for maximum protection."
                ),
                references=[
                    "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security",
                    "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html",
                    "https://hstspreload.org",
                ],
            )
        ]


def _referrer_policy(response: HttpResponse) -> str | None:
    """Return the policy that browsers apply to a page, or None if it sets none."""
    header = response.header("referrer-policy") or ""
    values = [value.strip().lower() for value in header.split(",")]
    for value in response.page.referrer_policies:
        values.append(_OLD_REFERRER_POLICIES.get(value.lower(), value.lower()))
    # Unknown values are skipped, so that sites can list newer policies last.
    return next((value for value in reversed(values) if value in _REFERRER_POLICIES), None)


class MissingReferrerPolicyCheck(BaseCheck):
    check_id = "HDR-005"
    name = "Missing or unsafe Referrer-Policy"
    description = (
        "Checks whether the page has a Referrer-Policy that keeps the paths and parameters "
        "of its URLs from other sites."
    )
    owasp = OWASP_A02
    detection_method = DetectionMethod.passive_header

    def run(self, response: HttpResponse) -> list[Finding]:
        if not is_html_page(response):
            return []
        policy = _referrer_policy(response)
        if policy in _LEAKY_REFERRER_POLICIES:
            title = "Referrer-Policy exposes full URLs to other sites"
            description = (
                f"The page sets the referrer policy '{policy}', which is less strict than the "
                "default of modern browsers. "
            )
            summary = f"The policy '{policy}' applies to the page."
            observed = policy
        elif policy is None:
            header = response.header("referrer-policy")
            title = "Missing Referrer-Policy header"
            description = (
                "The response does not include a valid Referrer-Policy header. Without it, "
                "browsers use their default referrer policy (typically 'strict-origin-when-"
                "cross-origin' in modern browsers, but older browsers may send full URLs). "
            )
            summary = "Referrer-Policy header is absent from the response, or has no valid value."
            observed = header or _ABSENT
        else:
            return []

        return [
            self._finding(
                response,
                title=title,
                description=(
                    f"{description}"
                    "This can expose sensitive URL parameters (session tokens, user IDs) in "
                    "the Referer header when users navigate to external sites."
                ),
                severity=Severity.low,
                component="Referrer-Policy",
                cwe_ids=[200],
                summary=summary,
                observed=observed,
                expected="Referrer-Policy: strict-origin-when-cross-origin",
                remediation=(
                    "Add a Referrer-Policy header to HTML responses:\n"
                    "  Referrer-Policy: strict-origin-when-cross-origin\n"
                    "Use 'no-referrer' for sensitive pages such as login or account pages."
                ),
                references=[
                    "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy",
                    "https://owasp.org/www-project-secure-headers/#referrer-policy",
                ],
            )
        ]


class MissingPermissionsPolicyCheck(BaseCheck):
    check_id = "HDR-006"
    name = "Missing or invalid Permissions-Policy"
    description = (
        "Checks whether the response includes a Permissions-Policy header to control "
        "access to browser features (camera, microphone, geolocation, etc.)."
    )
    owasp = OWASP_A02
    detection_method = DetectionMethod.passive_header

    def run(self, response: HttpResponse) -> list[Finding]:
        if not is_html_page(response):
            return []
        # Feature-Policy is the predecessor of the header, with a different syntax. Using
        # that syntax in the new header is a common mistake: browsers then ignore it.
        value = response.header("permissions-policy") or ""
        if _DICTIONARY_RE.fullmatch(value) or response.header("feature-policy"):
            return []

        return [
            self._finding(
                response,
                title=(
                    "Permissions-Policy header has no effect because its syntax is invalid"
                    if value
                    else "Missing Permissions-Policy header"
                ),
                description=(
                    "The response does not include a valid Permissions-Policy (formerly "
                    "Feature-Policy) header. Without it, embedded third-party scripts or iframes "
                    "may access browser features such as the camera, microphone, and geolocation "
                    "without explicit permission. This is a defence-in-depth gap rather than an "
                    "immediately exploitable vulnerability."
                ),
                severity=Severity.info,
                component="Permissions-Policy",
                cwe_ids=[693],
                summary=(
                    "Browsers ignore the Permissions-Policy header, because they cannot parse it."
                    if value
                    else "Permissions-Policy header is absent from the response."
                ),
                observed=value or _ABSENT,
                expected="Permissions-Policy: camera=(), microphone=(), geolocation=()",
                remediation=(
                    "Add a Permissions-Policy header to restrict feature access:\n"
                    "  Permissions-Policy: camera=(), microphone=(), geolocation=()\n"
                    "Adjust the policy to allow only the features your application requires."
                ),
                references=[
                    "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy",
                    "https://owasp.org/www-project-secure-headers/#permissions-policy",
                ],
            )
        ]


class ServerVersionDisclosureCheck(BaseCheck):
    check_id = "HDR-007"
    name = "Server version disclosure via Server header"
    description = (
        "Checks whether the Server response header discloses software name and version, "
        "which aids targeted vulnerability research by attackers."
    )
    owasp = OWASP_A02
    detection_method = DetectionMethod.passive_header

    def run(self, response: HttpResponse) -> list[Finding]:
        server = response.header("server") or ""
        if not _VERSION_RE.search(server):
            return []

        return [
            self._finding(
                response,
                title="Server software version disclosed in response header",
                description=(
                    "The Server header discloses the web server software and version: "
                    f"'{server}'. Attackers can use this information to identify known "
                    "vulnerabilities for the specific version and prioritize exploitation."
                ),
                severity=Severity.info,
                component="Server",
                cwe_ids=[200],
                summary=f"Server header reveals software version: '{server}'.",
                observed=server,
                expected="Server: (no version information)",
                remediation=(
                    "Configure your web server to suppress or genericise the Server header.\n"
                    "Apache: ServerTokens Prod\n"
                    "Nginx:  server_tokens off;\n"
                    "IIS:    Use URL Rewrite or custom response headers to remove Server."
                ),
                references=[
                    "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/02-Fingerprint_Web_Server",
                    "https://owasp.org/www-project-secure-headers/#server",
                ],
                false_positive_notes=(
                    "This check fires whenever a version number is detected in the Server header. "
                    "Some organisations intentionally expose this in staging environments."
                ),
            )
        ]


ALL_HEADER_CHECKS: list[BaseCheck] = [
    MissingCSPCheck(),
    MissingXContentTypeOptionsCheck(),
    MissingXFrameOptionsCheck(),
    MissingHSTSCheck(),
    MissingReferrerPolicyCheck(),
    MissingPermissionsPolicyCheck(),
    ServerVersionDisclosureCheck(),
]
