"""
Zelythion base check interface.

Every security check accepts an HttpResponse and returns a list of findings.

Design rules for checks:
- A check MUST NOT make network requests. The HTTP client does that.
- A check MUST return an empty list when nothing is detected.
- Severity and confidence must reflect actual evidence, not worst-case impact.
- Check IDs must match the pattern [A-Z]{2,6}-[0-9]{3,5} and be stable.
- Checks must document their false-positive conditions.
- Findings that describe the same problem on different pages should carry the
  same component and observed value, so that they can be merged in reports.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Sequence

from zelythion import __version__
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

OWASP_A01 = OWASPMapping(category_id="A01", category_name="Broken Access Control")
OWASP_A02 = OWASPMapping(category_id="A02", category_name="Security Misconfiguration")
OWASP_A03 = OWASPMapping(category_id="A03", category_name="Software Supply Chain Failures")
OWASP_A04 = OWASPMapping(category_id="A04", category_name="Cryptographic Failures")
OWASP_A08 = OWASPMapping(category_id="A08", category_name="Software or Data Integrity Failures")


class BaseCheck(ABC):
    """Abstract base class for all Zelythion security checks."""

    #: Stable check ID, e.g. "HDR-001". Must not change between releases.
    check_id: str

    #: Human-readable name shown in the checks list.
    name: str

    #: What this check detects and why it matters.
    description: str

    #: OWASP Top 10 category that findings are mapped to.
    owasp: OWASPMapping

    #: How findings are detected.
    detection_method: DetectionMethod

    #: Whether the check also runs on the plain HTTP front page of HTTPS sites.
    runs_on_http_probe: bool = False

    #: Whether the check also runs on the site's script files. All others see pages only.
    runs_on_scripts: bool = False

    @abstractmethod
    def run(self, response: HttpResponse) -> list[Finding]:
        """Inspect a response and return findings, or an empty list."""

    def _finding(
        self,
        response: HttpResponse,
        *,
        title: str,
        description: str,
        severity: Severity,
        component: str,
        cwe_ids: list[int],
        summary: str,
        observed: str,
        expected: str,
        remediation: str,
        references: Sequence[str],
        confidence: Confidence = Confidence.confirmed,
        false_positive_notes: str | None = None,
        url: str | None = None,
    ) -> Finding:
        """
        Build a finding for this check, with the response attached as evidence.

        url overrides the affected URL when it differs from the response's own.
        """
        return Finding(
            check_id=self.check_id,
            title=title,
            description=description,
            severity=severity,
            confidence=confidence,
            detection_method=self.detection_method,
            owasp=self.owasp,
            cwe_ids=cwe_ids,
            affected_url=url or response.url,
            affected_component=component,
            evidence=Evidence(
                summary=summary,
                http=HttpEvidence(
                    url=response.url,
                    status_code=response.status_code,
                    response_headers=response.headers,
                    response_time_ms=response.elapsed_ms,
                ),
                observed_value=observed,
                expected_value=expected,
            ),
            remediation=remediation,
            references=list(references),
            false_positive_notes=false_positive_notes,
            scanner_version=__version__,
        )


def is_html_page(response: HttpResponse) -> bool:
    """Return True for successfully served HTML documents."""
    return response.status_code == 200 and response.is_html()
