"""
Exposed secret checks.

Checks implemented:
  SEC-001  Secret key or token in a page or script

Coverage notes:
- The check is passive. It reads what the site sends anyway, and never uses a secret.
- Only secrets with an unmistakable format are found (SECRET_FORMATS in utils). Passwords
  and tokens without one are missed.
- Secrets that scripts add to a page are not found, not even if the page was rendered.
- Script files are searched if they are on a host within the scope of the scan. Those that
  scripts load are only known if pages are rendered.
- Keys that belong in pages, such as Stripe's pk_live_ and Google Maps keys, do not count.
- Reports name the kind of secret and a short hash of it, never the secret itself.

False-positive conditions:
- The secret may be revoked, or an example in documentation.
- With a login, a page can show users their own tokens on purpose.

References:
  https://cwe.mitre.org/data/definitions/200.html
  https://cwe.mitre.org/data/definitions/798.html
"""

from __future__ import annotations

import hashlib
import re

from zelythion.checks.base import OWASP_A02, BaseCheck
from zelythion.http_client import HttpResponse
from zelythion.models import Confidence, DetectionMethod, Finding, Severity
from zelythion.utils import SECRET_FORMATS

# Bounds the time spent on hostile responses. JavaScript bundles can have several megabytes.
_SEARCH_WINDOW = 1_000_000
SCRIPT_SEARCH_WINDOW = 5_000_000

# A page has few secrets. The limit keeps reports of hostile pages readable.
_MAX_FINDINGS = 20

_TEXT_TYPE_RE = re.compile(
    r"$|text/|application/(?:[\w.-]+\+)?(?:json|(?:x-)?(?:java|ecma)script|xml|yaml)\b"
)

# One of these is in every match. Looking for them first takes almost no time, and few
# responses have any. The name of the AWS key can be in upper and lower case.
_AWS_KIND = "AWS secret access key"
_HINTS: dict[str, tuple[str, ...]] = {
    "private key": ("PRIVATE KEY",),
    _AWS_KIND: ("accesskey", "access_key"),
    "GitHub token": ("ghs_", "ghp_", "gho_", "ghu_", "ghr_", "github_pat_"),
    "GitLab token": tuple(
        f"gl{name}-" for name in "pat dt rt ptt cbt oas ft agent soat imt ffct".split()
    ),
    "Slack token": ("xox", "xapp-"),
    "Slack webhook": ("hooks.slack.com",),
    "Stripe secret key": ("k_live_",),
    "SendGrid API key": ("SG.",),
    "npm token": ("npm_",),
    "Shopify token": ("shpat_", "shpca_", "shppa_", "shpss_"),
    "OpenAI API key": ("sk-",),
}

# Placeholders repeat a character, count up, or say what they are.
_MIN_DIFFERENT_CHARS = 7
_SEQUENCE_RE = re.compile(r"1234567|abcdefg", re.IGNORECASE)

# What can be inside a secret without being part of it: line breaks and escapes.
_FILLER_RE = re.compile(r"\\+[rn]|\\+|\s+|<br ?/?>|[\"']\s*\+\s*[\"']")


def _is_placeholder(secret: str) -> bool:
    # The end is random in every format. The beginning can be fixed.
    end = secret[-20:]
    return (
        len(set(end)) < _MIN_DIFFERENT_CHARS
        or _SEQUENCE_RE.search(end) is not None
        or "example" in secret.lower()
    )


class ExposedSecretCheck(BaseCheck):
    check_id = "SEC-001"
    name = "Secret key or token exposed"
    description = (
        "Checks whether pages and the site's own script files contain private keys, or access "
        "tokens of well-known services, which let anyone act on behalf of the site's owner."
    )
    owasp = OWASP_A02
    detection_method = DetectionMethod.passive_body
    runs_on_scripts = True

    def run(self, response: HttpResponse) -> list[Finding]:
        # Error pages count too. They are a common place for secrets.
        if not response.is_script and not _TEXT_TYPE_RE.match(response.content_type):
            return []
        window = SCRIPT_SEARCH_WINDOW if response.is_script else _SEARCH_WINDOW
        text = response.text[:window]
        findings: dict[str, Finding] = {}
        for kind, pattern in SECRET_FORMATS:
            searched = text.casefold() if kind == _AWS_KIND else text
            if not any(hint in searched for hint in _HINTS[kind]):
                continue
            for match in pattern.finditer(text):
                secret = _FILLER_RE.sub("", match.group("secret"))
                if _is_placeholder(secret):
                    continue
                digest = hashlib.sha256(secret.encode()).hexdigest()[:8]
                if digest not in findings:
                    findings[digest] = self._secret_finding(response, kind, digest)
                if len(findings) == _MAX_FINDINGS:
                    return list(findings.values())
        return list(findings.values())

    def _secret_finding(self, response: HttpResponse, kind: str, digest: str) -> Finding:
        return self._finding(
            response,
            title=f"{kind} exposed",
            description=(
                f"The response contains what looks like a {kind}. Everyone who can open this "
                "address can copy it and use it, until it is revoked."
            ),
            severity=Severity.high,
            confidence=Confidence.probable,
            component=f"{kind} ({digest})",
            cwe_ids=[200, 798],
            summary="The response contains text in the format of this kind of secret.",
            observed=f"{kind}, whose SHA-256 hash starts with {digest}. The value is left out.",
            expected="(no secrets in responses)",
            remediation=(
                "Revoke the secret first and create a new one, since it may have been copied "
                "already. Check the logs of the service for misuse.\n"
                "Keep the new one on the server, and let the page ask the server for what it "
                "needs."
            ),
            references=[
                "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html",
                "https://cwe.mitre.org/data/definitions/798.html",
            ],
            false_positive_notes=(
                "The secret may be revoked already, or an example. With a login, the page may "
                "show users their own token on purpose."
            ),
        )


ALL_SECRET_CHECKS: list[BaseCheck] = [ExposedSecretCheck()]
