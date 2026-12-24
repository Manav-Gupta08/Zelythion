"""
Cross-origin access checks.

Checks implemented:
  COR-001  Logged-in data readable from untrusted origins

Coverage notes:
- The check is passive. The scanner does not send an Origin header, so sites that allow
  whatever origin asks are missed. Only fixed values are seen.
- Allowed origins on the visitor's own computer, such as http://localhost:3000, are not
  reported, because nobody on the network can use them.
- "Access-Control-Allow-Origin: *" is not reported. Browsers do not allow it together with
  a login, and it is right for public data.

False-positive conditions:
- The response may be the same for everyone.
- The allowed http:// site may be one that browsers only open over HTTPS (HSTS).
- Browsers do not send cookies that are SameSite=Lax or Strict with such requests.

References:
  https://fetch.spec.whatwg.org/#http-cors-protocol
  https://cwe.mitre.org/data/definitions/942.html
"""

from __future__ import annotations

import re

from zelythion.checks.base import OWASP_A01, BaseCheck
from zelythion.http_client import HttpResponse
from zelythion.models import Confidence, DetectionMethod, Finding, Severity

# Browsers compare the value with the origin as text, so that other spellings match nothing,
# such as those with a wildcard or the default port.
_HTTP_ORIGIN_RE = re.compile(
    r"http://(?!(?:[^:]*\.)?localhost(?::|$)|127\.|\[::1\])[^\s/,?#@*A-Z]{1,300}(?<!:80)"
)


class UntrustedOriginCheck(BaseCheck):
    check_id = "COR-001"
    name = "Logged-in data readable from untrusted origins"
    description = (
        "Checks whether CORS headers let origins that anyone can use read responses that "
        "belong to a logged-in user."
    )
    owasp = OWASP_A01
    detection_method = DetectionMethod.passive_header

    def run(self, response: HttpResponse) -> list[Finding]:
        if not 200 <= response.status_code < 300:
            return []
        # Browsers accept no other spelling of "true".
        if (response.header("access-control-allow-credentials") or "").strip() != "true":
            return []
        origin = (response.header("access-control-allow-origin") or "").strip()
        if origin == "null":
            reason = (
                'The origin "null" is allowed. It is not a certain site: any site can send '
                "requests with it from a sandboxed frame."
            )
        elif response.is_https and _HTTP_ORIGIN_RE.fullmatch(origin):
            reason = (
                f"The origin {origin} is allowed, which is not encrypted. An attacker on the "
                "network can put a script into its pages."
            )
        else:
            return []

        return [
            self._finding(
                response,
                title="CORS lets untrusted origins read logged-in data",
                description=(
                    f"{reason} Because credentials are allowed too, that script can read this "
                    "response with the login of the visitor."
                ),
                severity=Severity.medium,
                confidence=Confidence.probable,
                component=f"Access-Control-Allow-Origin: {origin}",
                cwe_ids=[942, 346],
                summary="Credentials are allowed for an origin that cannot be trusted.",
                observed=f"Access-Control-Allow-Origin: {origin}",
                expected="An https:// origin that you trust, or no CORS headers",
                remediation=(
                    "Allow only the https:// origins that need the data:\n"
                    "  Access-Control-Allow-Origin: https://app.example.com\n"
                    '  Vary: Origin\nNever allow "null". If no other site needs the response '
                    "with a login, remove Access-Control-Allow-Credentials."
                ),
                references=[
                    "https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS",
                    "https://cwe.mitre.org/data/definitions/942.html",
                ],
                false_positive_notes=(
                    "This does not matter if the response is the same for everyone, or if the "
                    "login is a cookie with SameSite=Lax or Strict, which browsers do not send "
                    "with such requests. An http:// origin cannot be abused if browsers only open "
                    "that site over HTTPS (HSTS)."
                ),
            )
        ]


ALL_CORS_CHECKS: list[BaseCheck] = [UntrustedOriginCheck()]
