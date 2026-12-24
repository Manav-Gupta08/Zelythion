"""
Content-Security-Policy checks.

Checks implemented:
  HDR-008  Content-Security-Policy that does not stop injected scripts

Coverage notes:
- The check is passive. It evaluates the policies in the response header and in
  <meta> tags the way browsers do: 'unsafe-inline' has no effect next to a nonce
  or hash, 'strict-dynamic' overrides host lists, and a page with several policies
  is restricted by all of them.
- A missing policy is reported by HDR-001 instead. Policies in report-only mode do
  not count, because they block nothing.
- 'unsafe-eval', allowed hosts that serve attacker-controlled scripts, and missing
  object-src or base-uri directives are not reported.

False-positive conditions:
- Pages that never show data from users or other systems have nothing that could
  be used to inject a script.

References:
  https://www.w3.org/TR/CSP3/
  https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from zelythion.checks.base import OWASP_A02, BaseCheck, is_html_page
from zelythion.http_client import HttpResponse
from zelythion.models import DetectionMethod, Finding, Severity
from zelythion.utils import redact_text

# Ways to run an injected script, in the order in which they are reported.
_INLINE = "inline scripts"
_ANY_HOST = "scripts from any host"
_DATA_URLS = "scripts in data: URLs"
_ALL_RISKS = (_INLINE, _ANY_HOST, _DATA_URLS)

_MAX_QUOTED_LENGTH = 300

_ANY_HOST_RE = re.compile(r"https?:|(?:https?://)?\*(?::(?:\*|\d+))?/?")
_NONCE_OR_HASH_RE = re.compile(r"'(?:nonce|sha256|sha384|sha512)-[a-z0-9+/_-]+={0,2}'")


@dataclass(frozen=True)
class ContentPolicy:
    """One Content-Security-Policy. Names and values are in lowercase."""

    directives: dict[str, tuple[str, ...]]

    @classmethod
    def parse(cls, text: str) -> ContentPolicy:
        directives: dict[str, tuple[str, ...]] = {}
        for part in text.lower().split(";"):
            name, *values = part.split() or [""]
            if name:
                directives.setdefault(name, tuple(values))  # Browsers ignore repetitions.
        return cls(directives)

    def script_rule(self, kind: str) -> tuple[str, tuple[str, ...]] | None:
        """Return the directive that applies to script-src-elem or script-src-attr."""
        for name in (kind, "script-src", "default-src"):
            if name in self.directives:
                return name, self.directives[name]
        return None

    def script_risks(self) -> set[str]:
        """Return the ways to run an injected script that the policy leaves open."""
        if "sandbox" in self.directives and "allow-scripts" not in self.directives["sandbox"]:
            return set()
        risks = set()
        elements = self.script_rule("script-src-elem")
        attributes = self.script_rule("script-src-attr")
        if _allows_inline(elements) or _allows_inline(attributes):
            risks.add(_INLINE)
        if elements is None or "'strict-dynamic'" not in elements[1]:
            if elements is None or allows_any_host(elements[1]):
                risks.add(_ANY_HOST)
            if elements is None or "data:" in elements[1]:
                risks.add(_DATA_URLS)
        return risks


def _allows_inline(rule: tuple[str, tuple[str, ...]] | None) -> bool:
    if rule is None:
        return True
    sources = rule[1]
    return (
        "'unsafe-inline'" in sources
        and "'strict-dynamic'" not in sources
        and not any(_NONCE_OR_HASH_RE.fullmatch(source) for source in sources)
    )


def allows_any_host(sources: tuple[str, ...]) -> bool:
    """Return True if a source list matches every host, such as * or https:."""
    return any(_ANY_HOST_RE.fullmatch(source) for source in sources)


def header_policies(response: HttpResponse) -> list[ContentPolicy]:
    """Return the policies in the response header. Repeated headers are comma-separated."""
    header = response.header("content-security-policy")
    return [] if header is None else [ContentPolicy.parse(text) for text in header.split(",")]


def page_policies(response: HttpResponse) -> list[ContentPolicy]:
    """Return all policies of a page: those in the header and those in <meta> tags."""
    meta_policies = [ContentPolicy.parse(text) for text in response.page.meta_policies]
    for policy in meta_policies:
        policy.directives.pop("sandbox", None)  # Has no effect in a <meta> tag.
    return [*header_policies(response), *meta_policies]


class WeakCSPCheck(BaseCheck):
    check_id = "HDR-008"
    name = "Weak Content-Security-Policy"
    description = (
        "Checks whether the Content-Security-Policy of a page would stop an injected script. "
        "Policies that allow inline scripts or scripts from any host give little protection "
        "against XSS."
    )
    owasp = OWASP_A02
    detection_method = DetectionMethod.passive_header

    def run(self, response: HttpResponse) -> list[Finding]:
        if not is_html_page(response):
            return []
        policies = page_policies(response)
        if not policies:
            return []
        # A script runs only if every policy allows it.
        risks = set.intersection(*(policy.script_risks() for policy in policies))
        if not risks:
            return []

        rules = [rule for policy in policies if (rule := policy.script_rule("script-src-elem"))]
        if rules:
            observed = f"Allows {', '.join(risk for risk in _ALL_RISKS if risk in risks)}"
            quoted = "; ".join(" ".join([name, *sources]) for name, sources in rules)
            quoted = redact_text(quoted)  # Before a cut could split a token.
            if len(quoted) > _MAX_QUOTED_LENGTH:
                quoted = f"{quoted[:_MAX_QUOTED_LENGTH]}..."
            summary = f"Rules for scripts: {quoted}"
        else:
            observed = "No script-src or default-src directive"
            summary = "The policy does not restrict scripts."

        return [
            self._finding(
                response,
                title="Content-Security-Policy does not stop injected scripts",
                description=(
                    "The page has a Content-Security-Policy, but it leaves open at least one way "
                    "to run an injected script. If the page has a cross-site scripting (XSS) "
                    "flaw, the policy would not prevent its use."
                ),
                severity=Severity.medium,
                component="Content-Security-Policy",
                cwe_ids=[693],
                summary=summary,
                observed=observed,
                expected="script-src 'nonce-...' 'strict-dynamic'; object-src 'none'",
                remediation=(
                    "Allow scripts by a nonce that changes with every response, or by hash:\n"
                    "  Content-Security-Policy: script-src 'nonce-{random}' 'strict-dynamic'; "
                    "object-src 'none'; base-uri 'none'\n"
                    "Remove 'unsafe-inline', data:, and sources that match every host, such as "
                    "* and https:. Move inline event handlers into script files. "
                    "Use 'Content-Security-Policy-Report-Only' to test the new policy first."
                ),
                references=[
                    "https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP",
                    "https://csp.withgoogle.com/docs/strict-csp.html",
                    "https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html",
                ],
                false_positive_notes=(
                    "This is a gap in a second line of defence, not proof of an XSS flaw. Pages "
                    "that never show data from users or other systems gain little from a "
                    "stricter policy."
                ),
            )
        ]


ALL_CSP_CHECKS: list[BaseCheck] = [WeakCSPCheck()]
