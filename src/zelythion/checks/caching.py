"""
Caching checks.

Checks implemented:
  CCH-001  Session cookie in a response that shared caches may store

Coverage notes:
- The check is passive. It reads what the server allows caches to do (RFC 9111), and does
  not test whether a cache stores the response.
- Only cookies that look like a login count: those with HttpOnly, or a name such as
  "session" or "token". Well-known cookies of load balancers and bot protection do not.
- The scanner keeps cookies, like a browser. A site that sets the session cookie only for
  new visitors is checked on the first page that sets it, and not on later ones.
- Only an explicit lifetime counts. Caches may also store responses without one.
- Cookies set by redirects are not evaluated.

False-positive conditions:
- Many caches, among them those of nginx and Varnish, do not store responses with cookies
  unless they are configured to.
- The cookie may be the same for everyone.

References:
  https://www.rfc-editor.org/rfc/rfc9111#section-7.3
  https://cwe.mitre.org/data/definitions/524.html
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime

from zelythion.checks.base import OWASP_A02, BaseCheck
from zelythion.checks.cookies import parse_set_cookie
from zelythion.http_client import HttpResponse
from zelythion.models import Confidence, DetectionMethod, Finding, Severity

_SESSION_NAME_RE = re.compile(
    r"sess|token|jwt|csrf|xsrf|auth(?!or(?!i))|logged.?in|remember|(?:^|[^a-z])s?sid$",
    re.IGNORECASE,
)
_CSRF_NAME_RE = re.compile(r"csrf|xsrf", re.IGNORECASE)
# Set by the infrastructure in front of a site, often after its cache.
_INFRASTRUCTURE_RE = re.compile(
    r"__cf|_cfuvid|cf_|ARRAffinity|AWS[AE]LB|GCLB|BIGip|TS01|ak_bmsc|bm_|_abck|visid_incap"
    r"|incap_ses|nlbi_|datadome",
    re.IGNORECASE,
)

# A directive with an optional value, which can be quoted and then contain commas.
_DIRECTIVE_RE = re.compile(r"([\w-]+)(?:\s*=\s*(?:\"([^\"]*)\"|([^\s,\"]*)))?")

_NOT_SHARED = frozenset({"private", "no-store", "no-cache"})
# Responses to requests with an Authorization header are only shared with one of these.
_SHARED_WITH_LOGIN = frozenset({"public", "s-maxage", "must-revalidate"})


def _seconds(value: str) -> int:
    return int(value[:18]) if re.fullmatch(r"[0-9]+", value) else 0


def _date(value: str | None) -> datetime | None:
    try:
        date = parsedate_to_datetime(value or "")
    except (ValueError, TypeError, OverflowError):
        return None
    return date if date.tzinfo else date.replace(tzinfo=UTC)


def _is_shared(response: HttpResponse) -> bool:
    """Return True if shared caches may store a response and reuse it for some time."""
    if (response.header("vary") or "").strip() == "*":
        return False  # Never matches another request.
    cache_control = response.header("cache-control") or ""
    directives: dict[str, str] = {}
    for name, quoted, plain in _DIRECTIVE_RE.findall(cache_control):
        directives.setdefault(name.lower(), quoted or plain)
    if _NOT_SHARED & directives.keys():
        return False
    if response.with_authorization and not _SHARED_WITH_LOGIN & directives.keys():
        return False
    lifetime = directives.get("s-maxage", directives.get("max-age"))
    if lifetime is not None:
        return _seconds(lifetime) > 0
    expires = _date(response.header("expires"))
    return expires is not None and expires > (_date(response.header("date")) or datetime.now(UTC))


class CachedSessionCookieCheck(BaseCheck):
    check_id = "CCH-001"
    name = "Session cookie in a cacheable response"
    description = (
        "Checks whether responses that set a session cookie let shared caches, such as those "
        "of CDNs and proxies, store them and send the same cookie to other visitors."
    )
    owasp = OWASP_A02
    detection_method = DetectionMethod.passive_header

    def run(self, response: HttpResponse) -> list[Finding]:
        if not _is_shared(response):
            return []
        parsed = (parse_set_cookie(cookie.header) for cookie in response.own_cookies)
        cookies = {cookie.name: cookie for cookie in parsed}  # The last one of a name counts.
        return [
            self._cookie_finding(response, name)
            for name, cookie in cookies.items()
            if not cookie.is_deletion
            and not _INFRASTRUCTURE_RE.match(name)
            and (cookie.http_only or _SESSION_NAME_RE.search(name))
        ]

    def _cookie_finding(self, response: HttpResponse, name: str) -> Finding:
        consequence = (
            "Those visitors then share one token against forged requests, which no longer protects "
            "them from each other."
            if _CSRF_NAME_RE.search(name)
            else "If it identifies a session, they end up in the same one."
        )
        return self._finding(
            response,
            title=f"Shared caches may store the cookie '{name}'",
            description=(
                f"The response sets the cookie '{name}' and allows shared caches to store it. A "
                "cache between the site and its visitors can then send the cookie of one visitor "
                f"to others. {consequence}"
            ),
            severity=Severity.medium,
            confidence=Confidence.probable,
            component=f"Cacheable cookie: {name}",
            cwe_ids=[524],
            summary=(
                f"The response sets '{name}' with Cache-Control: "
                f"{response.header('cache-control') or '(absent)'}, "
                f"Expires: {response.header('expires') or '(absent)'}"
            ),
            # Without the lifetime, which can differ on every page.
            observed="The response may be stored by shared caches",
            expected="Cache-Control: private, or no-store",
            remediation=(
                "Do not let shared caches store responses that set a session cookie:\n"
                "  Cache-Control: private, no-cache\n"
                "If the page is the same for everyone, do not set the cookie there."
            ),
            references=[
                "https://www.rfc-editor.org/rfc/rfc9111#section-7.3",
                "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cache-Control",
            ],
            false_positive_notes=(
                "Many caches do not store responses with cookies unless they are configured to. "
                "It also does not matter if the cookie is the same for everyone."
            ),
        )


ALL_CACHING_CHECKS: list[BaseCheck] = [CachedSessionCookieCheck()]
