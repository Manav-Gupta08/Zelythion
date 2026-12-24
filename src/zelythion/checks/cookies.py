"""
Cookie attribute checks.

Checks implemented:
  CKI-001  Cookie missing Secure flag
  CKI-002  Cookie missing HttpOnly flag
  CKI-003  Cookie missing or weak SameSite attribute

Coverage notes:
- All checks are passive. They inspect Set-Cookie headers, including those sent
  by redirects. Cookie values are redacted before the checks see them.
- Each cookie is checked individually, so a page setting several cookies may
  produce several findings.
- Set-Cookie headers that delete a cookie are ignored.
- The Secure flag check only fires on HTTPS responses. On HTTP the whole
  transport is insecure, which is a transport-level finding.
- SameSite=None without Secure is treated as a higher-severity finding because
  it actively downgrades cross-site cookie protections.

False-positive conditions:
- CKI-001: Third-party analytics cookies injected by CDNs may lack Secure.
  The scanner reports what it observes; origin config may differ.
- CKI-002: Some cookies are intentionally readable by JavaScript.
  Treat as informational if no sensitive data is stored.

References:
  https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/06-Session_Management_Testing/02-Testing_for_Cookies_Attributes
  https://developer.mozilla.org/en-US/docs/Web/HTTP/Cookies
  https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html
"""

from __future__ import annotations

import re
from abc import abstractmethod
from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime

from zelythion.checks.base import OWASP_A02, BaseCheck
from zelythion.http_client import HttpResponse, SetCookie
from zelythion.models import DetectionMethod, Finding, Severity

_LIFETIME = frozenset({"expires", "max-age"})
_MAX_AGE_RE = re.compile(r"-?[0-9]+")  # Browsers ignore anything else.


@dataclass(frozen=True)
class ParsedCookie:
    """The security-relevant parts of a Set-Cookie header."""

    name: str
    secure: bool
    http_only: bool
    same_site: str | None
    """Lowercase SameSite value, "" if present without one, or None if absent."""
    is_deletion: bool
    """True if the header expires the cookie immediately."""
    observed: str
    """The header without its lifetime, which often differs on every response."""


def parse_set_cookie(header: str) -> ParsedCookie:
    """Parse a Set-Cookie header the way browsers do (RFC 6265, section 5.2)."""
    pair, *raw_attributes = header.split(";")
    name, equals, _value = pair.partition("=")

    attributes: dict[str, str] = {}
    for attribute in raw_attributes:
        key, _, value = attribute.partition("=")
        attributes[key.strip().lower()] = value.strip()

    return ParsedCookie(
        name=name.strip() if equals and name.strip() else "(unnamed)",
        secure="secure" in attributes,
        http_only="httponly" in attributes,
        same_site=attributes["samesite"].lower() if "samesite" in attributes else None,
        is_deletion=_is_expired(attributes),
        observed=";".join(
            [pair, *(a for a in raw_attributes if a.split("=")[0].strip().lower() not in _LIFETIME)]
        ),
    )


def _is_expired(attributes: dict[str, str]) -> bool:
    """Return True if Max-Age, or Expires in its absence, is not in the future."""
    if _MAX_AGE_RE.fullmatch(max_age := attributes.get("max-age", "")):
        return max_age.startswith("-") or not max_age.strip("0")
    try:
        expires = parsedate_to_datetime(attributes.get("expires", ""))
    except (ValueError, TypeError, OverflowError):
        return False
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=UTC)
    return expires <= datetime.now(tz=UTC)


class CookieCheck(BaseCheck):
    """Base class for checks that look at one cookie at a time."""

    owasp = OWASP_A02
    detection_method = DetectionMethod.passive_cookie

    def run(self, response: HttpResponse) -> list[Finding]:
        findings = []
        for set_cookie in response.set_cookies:
            cookie = parse_set_cookie(set_cookie.header)
            if cookie.is_deletion:
                continue
            finding = self._check_cookie(response, set_cookie, cookie)
            if finding is not None:
                findings.append(finding)
        return findings

    @abstractmethod
    def _check_cookie(
        self, response: HttpResponse, set_cookie: SetCookie, cookie: ParsedCookie
    ) -> Finding | None:
        """Return a finding if the cookie is misconfigured."""


class MissingSecureFlagCheck(CookieCheck):
    check_id = "CKI-001"
    name = "Cookie missing Secure flag"
    description = (
        "Checks whether cookies set by HTTPS responses include the Secure flag. "
        "Without it, the cookie will be transmitted over plain HTTP connections."
    )

    def _check_cookie(
        self, response: HttpResponse, set_cookie: SetCookie, cookie: ParsedCookie
    ) -> Finding | None:
        if cookie.secure or not set_cookie.url.startswith("https://"):
            return None

        return self._finding(
            response,
            title=f"Cookie '{cookie.name}' is missing the Secure flag",
            description=(
                f"The cookie '{cookie.name}' is set over HTTPS but does not include "
                "the Secure flag. Without this flag, the browser will transmit the "
                "cookie over any HTTP connection to the same domain, where it can be "
                "intercepted by a network attacker (e.g., on shared Wi-Fi)."
            ),
            severity=Severity.medium,
            component=f"Cookie: {cookie.name}",
            cwe_ids=[614, 311],
            summary=f"Cookie '{cookie.name}' is set without the Secure attribute.",
            observed=cookie.observed,
            expected=f"{cookie.name}=<value>; Secure; ...",
            remediation=(
                f"Add the Secure flag to the '{cookie.name}' cookie:\n"
                f"  Set-Cookie: {cookie.name}=<value>; Secure; ...\n"
                "Ensure all sensitive cookies include Secure."
            ),
            references=[
                "https://developer.mozilla.org/en-US/docs/Web/HTTP/Cookies#restrict_access_to_cookies",
                "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/06-Session_Management_Testing/02-Testing_for_Cookies_Attributes",
            ],
            url=set_cookie.url,
        )


class MissingHttpOnlyFlagCheck(CookieCheck):
    check_id = "CKI-002"
    name = "Cookie missing HttpOnly flag"
    description = (
        "Checks whether cookies include the HttpOnly flag to prevent JavaScript access, "
        "which reduces the impact of XSS attacks."
    )

    def _check_cookie(
        self, response: HttpResponse, set_cookie: SetCookie, cookie: ParsedCookie
    ) -> Finding | None:
        if cookie.http_only:
            return None

        return self._finding(
            response,
            title=f"Cookie '{cookie.name}' is missing the HttpOnly flag",
            description=(
                f"The cookie '{cookie.name}' does not include the HttpOnly flag. "
                "Without this flag, the cookie value is accessible via JavaScript "
                "(document.cookie). In the event of a cross-site scripting (XSS) "
                "vulnerability, an attacker could steal this cookie and hijack "
                "the user's session."
            ),
            severity=Severity.medium,
            component=f"Cookie: {cookie.name}",
            cwe_ids=[1004, 79],
            summary=f"Cookie '{cookie.name}' is set without the HttpOnly attribute.",
            observed=cookie.observed,
            expected=f"{cookie.name}=<value>; HttpOnly; ...",
            remediation=(
                f"Add the HttpOnly flag to the '{cookie.name}' cookie:\n"
                f"  Set-Cookie: {cookie.name}=<value>; HttpOnly; ...\n"
                "Session cookies and other sensitive cookies should always be HttpOnly."
            ),
            references=[
                "https://developer.mozilla.org/en-US/docs/Web/HTTP/Cookies#restrict_access_to_cookies",
                "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html#httponly-attribute",
            ],
            false_positive_notes=(
                "Some cookies are intentionally readable by JavaScript (e.g., CSRF tokens "
                "that must be read and sent in request headers). Review before remediating."
            ),
            url=set_cookie.url,
        )


class WeakSameSiteCheck(CookieCheck):
    check_id = "CKI-003"
    name = "Cookie missing or weak SameSite attribute"
    description = (
        "Checks whether cookies have a SameSite attribute set to Strict or Lax. "
        "SameSite=None without Secure, or no SameSite at all, weakens CSRF protections."
    )

    def _check_cookie(
        self, response: HttpResponse, set_cookie: SetCookie, cookie: ParsedCookie
    ) -> Finding | None:
        if cookie.same_site in ("strict", "lax"):
            return None

        if cookie.same_site == "none" and not cookie.secure:
            severity = Severity.high
            issue = (
                "SameSite=None requires the Secure flag. Without it, modern browsers "
                "reject the cookie entirely, breaking functionality. This combination "
                "also allows cross-site request forgery attacks in older browsers."
            )
        elif cookie.same_site == "none":
            severity = Severity.medium
            issue = (
                "SameSite=None disables all cross-site cookie restrictions, allowing "
                "the cookie to be sent in cross-site requests. This weakens CSRF "
                "protections and should only be used when cross-site cookie sharing "
                "is explicitly required (e.g., third-party OAuth flows)."
            )
        else:
            severity = Severity.low
            issue = (
                "The cookie has no valid SameSite attribute. Modern browsers default to "
                "SameSite=Lax, but this is not guaranteed across all browsers and "
                "should be set explicitly."
            )

        return self._finding(
            response,
            title=f"Cookie '{cookie.name}' has weak SameSite configuration",
            description=f"The cookie '{cookie.name}' has a SameSite misconfiguration: {issue}",
            severity=severity,
            component=f"Cookie: {cookie.name}",
            cwe_ids=[352, 1275],
            summary=f"Cookie '{cookie.name}' has a missing or weak SameSite attribute.",
            observed=cookie.observed,
            expected=f"{cookie.name}=<value>; SameSite=Lax; ...  or  SameSite=Strict",
            remediation=(
                f"Set the SameSite attribute on '{cookie.name}':\n"
                f"  Set-Cookie: {cookie.name}=<value>; SameSite=Strict; ...\n"
                "Use Strict for session cookies. Use Lax for cookies needed "
                "in top-level navigation. Only use None for explicitly cross-site cookies."
            ),
            references=[
                "https://developer.mozilla.org/en-US/docs/Web/HTTP/Cookies#controlling_third-party_cookies_with_samesite",
                "https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html",
            ],
            url=set_cookie.url,
        )


ALL_COOKIE_CHECKS: list[BaseCheck] = [
    MissingSecureFlagCheck(),
    MissingHttpOnlyFlagCheck(),
    WeakSameSiteCheck(),
]
