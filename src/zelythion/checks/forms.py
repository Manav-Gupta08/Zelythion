"""
Form checks.

Checks implemented:
  FRM-001  Form that sends a password in the URL or unencrypted

Coverage notes:
- The check is passive. It reads forms and never fills in or submits them.
- Only fields that browsers send count: they need a name and must not be disabled.
- The formaction and formmethod attributes of buttons are not evaluated.
- At most 20 addresses are reported per page and problem.
- Forms on http:// pages are covered by TLS-001 and TLS-003 instead.

False-positive conditions:
- Scripts can handle a form themselves, so that the browser never submits it. A form
  without a method attribute is therefore reported with tentative confidence.

References:
  https://cwe.mitre.org/data/definitions/598.html
  https://cwe.mitre.org/data/definitions/523.html
"""

from __future__ import annotations

import ipaddress
import urllib.parse
from itertools import islice

from zelythion.checks.base import OWASP_A04, BaseCheck, is_html_page
from zelythion.checks.csp import page_policies
from zelythion.checks.headers import enables_hsts
from zelythion.http_client import HttpResponse
from zelythion.models import Confidence, DetectionMethod, Finding, Severity

# A page needs few login forms. The limit keeps reports of hostile pages readable.
_MAX_TARGETS = 20


class PasswordFormCheck(BaseCheck):
    check_id = "FRM-001"
    name = "Form sends a password insecurely"
    description = (
        "Checks whether forms with a password field send it as part of the URL, or from an "
        "HTTPS page to an http:// address."
    )
    owasp = OWASP_A04
    detection_method = DetectionMethod.passive_body

    def run(self, response: HttpResponse) -> list[Finding]:
        if not is_html_page(response):
            return []
        base_url = response.page.base_url(response.url)
        upgraded = any(
            "upgrade-insecure-requests" in policy.directives for policy in page_policies(response)
        )
        unencrypted: dict[str, None] = {}
        in_url: dict[str, bool] = {}
        for form in dict.fromkeys(response.page.password_forms):
            # Without an action, a form is sent to the page itself, whatever the base URL.
            # The same form is often on every page, so the page is not part of its name.
            target = "form without an action"
            if form.action:
                try:
                    action = urllib.parse.urljoin(base_url, form.action)
                    parsed = urllib.parse.urlsplit(action)
                except ValueError:
                    continue
                if parsed.scheme not in ("http", "https"):
                    continue
                # Parameters of the address itself do not matter here.
                target = action.partition("#")[0].partition("?")[0]
                if (
                    parsed.scheme == "http"
                    and response.is_https
                    and not upgraded
                    and not _hsts_applies(response, parsed.hostname)
                ):
                    unencrypted[target] = None
            if form.method in ("get", ""):
                in_url[target] = in_url.get(target, False) or form.method == "get"

        return [
            *(
                self._unencrypted_finding(response, target)
                for target in islice(unencrypted, _MAX_TARGETS)
            ),
            *(
                self._url_finding(response, target, sure)
                for target, sure in islice(in_url.items(), _MAX_TARGETS)
            ),
        ]

    def _unencrypted_finding(self, response: HttpResponse, target: str) -> Finding:
        return self._finding(
            response,
            title="Form sends a password unencrypted",
            description=(
                "A form with a password field on an HTTPS page is submitted to an http:// "
                "address. Anyone on the network path can read the password. Visitors see a page "
                "that looks secure, and not every browser warns them."
            ),
            severity=Severity.high,
            component=f"Password sent unencrypted: {target}",
            cwe_ids=[319, 523],
            summary="A form with a password field is submitted over plain HTTP.",
            observed=f"action: {target}",
            expected="An action that starts with https://",
            remediation=(
                "Submit the form to an https:// address, and make sure that the server accepts "
                "logins over HTTPS only."
            ),
            references=[
                "https://cwe.mitre.org/data/definitions/523.html",
                "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
            ],
            false_positive_notes=(
                "Browsers use HTTPS anyway if they know from another response that the host "
                "requires it (HSTS)."
            ),
        )

    def _url_finding(self, response: HttpResponse, target: str, sure: bool) -> Finding:
        return self._finding(
            response,
            title="Form sends a password in the URL",
            description=(
                "A form with a password field is submitted with GET, which puts the password in "
                "the URL. URLs are kept in the browser history and in the logs of servers and "
                "proxies, and can be passed on to other sites."
            ),
            severity=Severity.medium,
            confidence=Confidence.probable if sure else Confidence.tentative,
            component=f"Password in URL: {target}",
            cwe_ids=[598],
            summary=(
                "The form has method=get."
                if sure
                else "The form has no method, so browsers use GET unless a script handles it."
            ),
            observed="method: get" if sure else "method: (not set, the default is get)",
            expected="method: post",
            remediation=(
                'Set method="post" on the form, also if a script normally handles it: if the '
                "script does not load, the browser submits the form on its own.\n"
                '  <form method="post" action="/login">'
            ),
            references=[
                "https://cwe.mitre.org/data/definitions/598.html",
                "https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html",
            ],
            false_positive_notes=(
                "If a script always handles the form, the browser does not submit it and the "
                "password is not in the URL."
            ),
        )


def _hsts_applies(response: HttpResponse, host: str | None) -> bool:
    """Return True if the page itself has browsers use HTTPS for this host."""
    if host is None or host != urllib.parse.urlsplit(response.url).hostname:
        return False
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return enables_hsts(response)
    return False  # Browsers ignore HSTS for IP addresses.


ALL_FORM_CHECKS: list[BaseCheck] = [PasswordFormCheck()]
