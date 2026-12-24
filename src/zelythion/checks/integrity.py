"""
Subresource integrity checks.

Checks implemented:
  SRI-001  Third-party script or stylesheet loaded without an integrity hash

Coverage notes:
- The check is passive. It inspects <script src> and <link rel="stylesheet">
  tags. Resources added by scripts are only seen if the page was rendered.
- Only resources from a different host than the page are considered.
- Findings are grouped by the host serving the resources.

False-positive conditions:
- Services that change their files without changing the URL (analytics, payment,
  and tag manager scripts) cannot be pinned with an integrity hash.
- A different host may still belong to the same organisation.

References:
  https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity
"""

from __future__ import annotations

import urllib.parse
from collections import defaultdict

from zelythion.checks.base import OWASP_A08, BaseCheck, is_html_page
from zelythion.http_client import HttpResponse
from zelythion.models import DetectionMethod, Finding, Severity


class MissingSubresourceIntegrityCheck(BaseCheck):
    check_id = "SRI-001"
    name = "Third-party script without integrity hash"
    description = (
        "Checks whether scripts and stylesheets loaded from other hosts carry an integrity "
        "attribute. Without it, whoever controls or compromises that host can run code in "
        "the page."
    )
    owasp = OWASP_A08
    detection_method = DetectionMethod.passive_body

    def run(self, response: HttpResponse) -> list[Finding]:
        if not is_html_page(response):
            return []

        base_url = response.page.base_url(response.url)
        page_host = urllib.parse.urlparse(response.url).hostname
        urls_by_host: defaultdict[str, dict[str, None]] = defaultdict(dict)
        for resource in response.page.resources:
            if resource.kind not in ("script", "stylesheet") or resource.has_integrity:
                continue
            try:
                url = urllib.parse.urljoin(base_url, resource.url)
                parsed = urllib.parse.urlparse(url)
            except ValueError:
                continue
            if parsed.scheme in ("http", "https") and parsed.hostname not in (None, page_host):
                urls_by_host[str(parsed.hostname)][url] = None

        return [
            self._host_finding(response, host, list(urls)) for host, urls in urls_by_host.items()
        ]

    def _host_finding(self, response: HttpResponse, host: str, urls: list[str]) -> Finding:
        return self._finding(
            response,
            title="Third-party resources loaded without Subresource Integrity",
            description=(
                f"The page loads {len(urls)} script(s) or stylesheet(s) from '{host}' without "
                "an integrity attribute. If that host is compromised or its files are replaced, "
                "browsers will run the modified code with full access to the page."
            ),
            severity=Severity.low,
            component=f"External host: {host}",
            cwe_ids=[353, 829],
            summary=f"No integrity attribute on: {', '.join(urls[:3])}",
            observed=f"Resources from {host} without integrity",
            expected='integrity="sha384-..." crossorigin="anonymous"',
            remediation=(
                "Pin each third-party file to a known version with an integrity hash:\n"
                '  <script src="https://cdn.example/lib-1.2.3.js"\n'
                '          integrity="sha384-..." crossorigin="anonymous"></script>\n'
                "Alternatively, serve the file from your own host."
            ),
            references=[
                "https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity",
                "https://cheatsheetseries.owasp.org/cheatsheets/Third_Party_Javascript_Management_Cheat_Sheet.html",
            ],
            false_positive_notes=(
                "Services that update their files in place, such as analytics and payment "
                "scripts, cannot be pinned. Restrict those with a Content-Security-Policy."
            ),
        )


ALL_INTEGRITY_CHECKS: list[BaseCheck] = [MissingSubresourceIntegrityCheck()]
