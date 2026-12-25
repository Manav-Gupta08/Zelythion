"""
Zelythion finding and scan result models.

Findings are the primary output of the scanner. Every finding must carry
sufficient evidence for an operator to independently verify the issue,
appropriate context for remediation, and honest confidence metadata.

Design principles:
- Evidence before conclusions: a finding is not confirmed unless evidence
  explicitly supports it.
- No fabricated data: severity, confidence, and CVSS are never assigned
  without documented rationale.
- Sensitive data redaction: every field that can hold target-controlled text is
  redacted on construction, so a model instance never contains a secret.
- Stable identifiers: check IDs are stable across scanner versions so that
  findings can be tracked over time.
"""

from __future__ import annotations

import uuid
from collections import Counter
from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated, Any

from pydantic import AfterValidator, BaseModel, BeforeValidator, Field, field_validator

from zelythion.utils import redact_headers, redact_text, redact_url_query_params, safe_excerpt

# ---------------------------------------------------------------------------
# Redacting field types
# ---------------------------------------------------------------------------


def _safe_text(max_length: int) -> BeforeValidator:
    """
    Redact and shorten a text field before validation.

    Over-long values are shortened rather than rejected: their length is often
    under the target's control, and an oversized header must not be able to
    suppress the finding that reports it.
    """

    def clean(value: object) -> object:
        return safe_excerpt(value, max_length) if isinstance(value, str) else value

    return BeforeValidator(clean)


SafeUrl = Annotated[str, AfterValidator(lambda url: redact_text(redact_url_query_params(url)))]
SafeHeaders = Annotated[dict[str, str], AfterValidator(redact_headers)]

# ---------------------------------------------------------------------------
# Enumerations
# ---------------------------------------------------------------------------


class Severity(StrEnum):
    """
    Finding severity classification.

    Severity reflects the potential business impact of the issue, not the
    technical CVSS score. Assign conservatively — prefer lower severity
    when evidence is ambiguous.
    """

    critical = "critical"
    """Exploitable with likely severe business impact. Requires immediate action."""

    high = "high"
    """Exploitable or near-exploitable with significant impact."""

    medium = "medium"
    """Notable weakness that may be exploitable under specific conditions."""

    low = "low"
    """Minor weakness or defence-in-depth gap with limited direct impact."""

    info = "info"
    """Observation, best-practice note, or informational finding without direct risk."""

    @property
    def rank(self) -> int:
        """Sort position, where 0 is the most severe."""
        return list(Severity).index(self)


class Confidence(StrEnum):
    """
    Scanner confidence in the finding's accuracy.

    Confidence reflects how certain the scanner is that the finding
    accurately represents an actual security weakness — independent of
    its severity.
    """

    confirmed = "confirmed"
    """
    The scanner has high-confidence evidence directly supporting this finding.
    Example: A certificate is provably expired.
    """

    probable = "probable"
    """
    The scanner has reasonable evidence. Manual verification is recommended.
    Example: A header is missing from multiple observed responses.
    """

    tentative = "tentative"
    """
    The scanner observed a potential indicator. False positives are likely
    without additional investigation.
    Example: A single response lacked an optional header.
    """

    informational = "informational"
    """
    An observation with no direct security implication. Included for context.
    """


class FindingStatus(StrEnum):
    """Lifecycle status of a finding."""

    open = "open"
    """Newly identified; not yet reviewed."""

    confirmed = "confirmed"
    """Manually verified by a security engineer."""

    false_positive = "false_positive"
    """Determined to be a scanner false positive after investigation."""

    remediated = "remediated"
    """The underlying weakness has been addressed."""

    accepted = "accepted"
    """Risk accepted by an authorized decision maker."""

    wont_fix = "wont_fix"
    """Acknowledged but will not be remediated."""


class DetectionMethod(StrEnum):
    """How the finding was detected."""

    passive_header = "passive_header"
    passive_body = "passive_body"
    passive_cookie = "passive_cookie"
    passive_tls = "passive_tls"
    passive_redirect = "passive_redirect"
    active_probe = "active_probe"
    configuration_analysis = "configuration_analysis"
    dependency_analysis = "dependency_analysis"
    manual = "manual"


# ---------------------------------------------------------------------------
# Evidence
# ---------------------------------------------------------------------------


class HttpEvidence(BaseModel):
    """
    Sanitized HTTP request/response evidence for a finding.

    Sensitive headers (Authorization, Cookie, Set-Cookie values, etc.) and
    sensitive URL parameters are redacted on construction.
    """

    model_config = {"frozen": True}

    url: SafeUrl = Field(description="The request URL (query parameters may be redacted).")
    method: str = Field(default="GET", description="HTTP method.")
    request_headers: SafeHeaders = Field(
        default_factory=dict,
        description="Sanitized request headers (sensitive values redacted).",
    )
    status_code: int | None = Field(default=None, description="HTTP response status code.")
    response_headers: SafeHeaders = Field(
        default_factory=dict,
        description="Sanitized response headers (sensitive values redacted).",
    )
    response_excerpt: Annotated[str | None, _safe_text(2048)] = Field(
        default=None,
        max_length=2048,
        description="Short, relevant excerpt of the response body (sanitized).",
    )
    response_time_ms: float | None = Field(
        default=None,
        description="Response time in milliseconds.",
    )

    @field_validator("method")
    @classmethod
    def method_uppercase(cls, v: str) -> str:
        return v.upper()


class Evidence(BaseModel):
    """
    Structured evidence supporting a finding.

    The evidence field is intentionally flexible to support different
    check types. Always include enough information for an operator to
    manually verify the finding without running the scanner again.
    """

    model_config = {"frozen": True}

    summary: Annotated[str, _safe_text(500)] = Field(
        description="One-sentence summary of what the evidence shows.",
        max_length=500,
    )
    http: HttpEvidence | None = Field(
        default=None,
        description="HTTP request/response evidence (if applicable).",
    )
    observed_value: Annotated[str | None, _safe_text(1024)] = Field(
        default=None,
        max_length=1024,
        description=(
            "The specific observed value that triggered this finding (e.g., a header value)."
        ),
    )
    expected_value: Annotated[str | None, _safe_text(1024)] = Field(
        default=None,
        max_length=1024,
        description="What a safe value or configuration would look like.",
    )
    extra: dict[str, Any] = Field(
        default_factory=dict,
        description="Check-specific additional evidence fields.",
    )


# ---------------------------------------------------------------------------
# OWASP mapping
# ---------------------------------------------------------------------------


class OWASPMapping(BaseModel):
    """Maps a finding to an OWASP Top 10 category."""

    model_config = {"frozen": True}

    edition: str = Field(
        default="2025",
        description="OWASP Top 10 edition year (e.g., '2021', '2025').",
    )
    category_id: str = Field(
        description="Category identifier (e.g., 'A02').",
    )
    category_name: str = Field(
        description="Human-readable category name (e.g., 'Security Misconfiguration').",
    )


# ---------------------------------------------------------------------------
# Finding
# ---------------------------------------------------------------------------


class Finding(BaseModel):
    """
    A single security finding produced by a scanner check.

    A finding must never be created without evidence. The confidence field
    must reflect the actual certainty of the detection, not the potential
    impact of the issue if real.
    """

    model_config = {"frozen": True}

    # --- Identity ---
    id: str = Field(
        default_factory=lambda: str(uuid.uuid4()),
        description="Unique finding ID for this scan run.",
    )
    check_id: str = Field(
        pattern=r"^[A-Z]{2,6}-[0-9]{3,5}$",
        description=(
            "Stable check identifier (e.g., 'HDR-001'). "
            "Consistent across scanner versions for tracking purposes."
        ),
    )

    # --- Classification ---
    title: Annotated[str, _safe_text(200)] = Field(
        description="Short, human-readable finding title.",
        max_length=200,
    )
    description: Annotated[str, _safe_text(4000)] = Field(
        description="Detailed description of the weakness and its implications.",
        max_length=4000,
    )
    severity: Severity = Field(description="Finding severity.")
    confidence: Confidence = Field(description="Scanner confidence in this finding's accuracy.")
    status: FindingStatus = Field(
        default=FindingStatus.open,
        description="Finding lifecycle status.",
    )
    detection_method: DetectionMethod = Field(description="How this finding was detected.")

    # --- OWASP / CWE mapping ---
    owasp: OWASPMapping | None = Field(
        default=None,
        description="OWASP Top 10 mapping.",
    )
    cwe_ids: list[int] = Field(
        default_factory=list,
        description="Relevant CWE identifiers.",
    )

    # --- Location ---
    affected_url: SafeUrl = Field(description="URL of the affected resource.")
    additional_urls: list[SafeUrl] = Field(
        default_factory=list,
        description="Other URLs where the same issue was observed during the scan.",
    )
    affected_component: Annotated[str | None, _safe_text(200)] = Field(
        default=None,
        description="Specific component affected (e.g., header name, cookie name).",
    )

    # --- Evidence ---
    evidence: Evidence = Field(description="Evidence supporting this finding.")

    # --- Remediation ---
    remediation: Annotated[str, _safe_text(4000)] = Field(
        description="Concrete, actionable remediation guidance.",
        max_length=4000,
    )
    references: list[str] = Field(
        default_factory=list,
        description="Authoritative references (OWASP WSTG, MDN, RFC, etc.).",
    )

    # --- Metadata ---
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(tz=UTC),
        description="UTC timestamp when this finding was created.",
    )
    scanner_version: str = Field(
        description="Version of Zelythion that produced this finding.",
    )
    false_positive_notes: Annotated[str | None, _safe_text(4000)] = Field(
        default=None,
        description="Notes on known false-positive conditions for this check.",
    )


# ---------------------------------------------------------------------------
# Scan Result
# ---------------------------------------------------------------------------


class ScanStatus(StrEnum):
    """Overall outcome of a scan."""

    complete = "complete"
    """The scan ran to the end of its configured budgets."""

    timed_out = "timed_out"
    """The scan hit max_scan_duration; results are partial."""

    cancelled = "cancelled"
    """The operator interrupted the scan; results are partial."""

    login_failed = "login_failed"
    """The target asked for a login although credentials were supplied."""

    failed = "failed"
    """No page could be retrieved, so nothing was assessed."""


class ScanStats(BaseModel):
    """Aggregate statistics for a completed scan."""

    model_config = {"frozen": True}

    total_requests: int = Field(default=0, ge=0)
    pages_discovered: int = Field(default=0, ge=0)
    checks_executed: int = Field(default=0, ge=0)
    checks_skipped: int = Field(default=0, ge=0)
    duration_seconds: float = Field(default=0.0, ge=0.0)
    errors: int = Field(default=0, ge=0)


class ResolvedFinding(BaseModel):
    """A finding of the baseline that is gone from some or all of its pages."""

    model_config = {"frozen": True}

    check_id: str
    title: Annotated[str, _safe_text(200)]
    severity: Severity
    urls: list[SafeUrl] = Field(description="Pages that were checked and do not have it now.")
    affected_component: Annotated[str | None, _safe_text(200)] = None


class BaselineComparison(BaseModel):
    """How the findings of a scan differ from those of an earlier one."""

    model_config = {"frozen": True}

    scan_id: str = Field(description="ID of the baseline scan.")
    started_at: datetime = Field(description="UTC start time of the baseline scan.")
    new_urls: dict[str, list[SafeUrl]] = Field(
        description="IDs of new findings, with the URLs where the baseline did not have them."
    )
    resolved: list[ResolvedFinding] = Field(
        description="Findings that are gone. Empty if the scan is incomplete."
    )
    unchecked: int = Field(
        default=0,
        description="Number of findings on pages that were not checked. They may still exist.",
    )


class ScanResult(BaseModel):
    """
    Complete result of a scan run.

    This is the root object serialized into JSON and HTML reports.
    It must not be modified after the scan completes.
    """

    model_config = {"frozen": True}

    # --- Identity ---
    scan_id: str = Field(
        default_factory=lambda: str(uuid.uuid4()),
        description="Unique identifier for this scan run.",
    )
    scanner_version: str = Field(description="Zelythion version that produced this scan.")

    # --- Target ---
    target: SafeUrl = Field(description="Normalized target URL.")
    scan_profile: str = Field(description="Scan profile used (passive or active).")
    authenticated: bool = Field(
        default=False,
        description="True if the scan was run with login credentials.",
    )
    rendered: bool = Field(
        default=False,
        description="True if pages were rendered in a browser.",
    )

    # --- Timing ---
    started_at: datetime = Field(description="UTC scan start time.")
    completed_at: datetime | None = Field(
        default=None,
        description="UTC scan completion time (None if scan did not complete normally).",
    )
    timed_out: bool = Field(
        default=False,
        description="True if the scan hit the maximum duration limit.",
    )
    cancelled: bool = Field(
        default=False,
        description="True if the scan was cancelled by the operator.",
    )
    login_failed: bool = Field(
        default=False,
        description="True if the target did not accept the credentials, or ended the session.",
    )

    # --- Results ---
    findings: list[Finding] = Field(default_factory=list)
    errors: list[Annotated[str, _safe_text(1000)]] = Field(
        default_factory=list,
        description="Non-fatal errors encountered during the scan.",
    )
    stats: ScanStats = Field(default_factory=ScanStats)
    baseline: BaselineComparison | None = Field(
        default=None,
        description="Comparison with an earlier scan, if one was requested.",
    )

    # --- Coverage notes ---
    coverage_limitations: list[str] = Field(
        default_factory=list,
        description=(
            "Documented reasons why certain checks or categories could not be "
            "fully evaluated. A scan with no findings is not proof of security."
        ),
    )

    # --- For comparisons, not part of reports ---
    checked_urls: list[SafeUrl] = Field(
        default_factory=list,
        description="URLs whose problems, if they had any, would be among the findings.",
    )
    searched_scripts: list[SafeUrl] = Field(
        default_factory=list,
        description="URLs of script files, on which only the checks for scripts were run.",
    )
    urls_not_visited: int = Field(
        default=0, description="Number of URLs that were found but exceeded a limit of the scan."
    )

    @property
    def status(self) -> ScanStatus:
        """Overall outcome of the scan, independent of what it found."""
        if self.cancelled:
            return ScanStatus.cancelled
        if self.timed_out:
            return ScanStatus.timed_out
        if self.stats.pages_discovered == 0:
            return ScanStatus.failed
        if self.login_failed:
            return ScanStatus.login_failed
        return ScanStatus.complete

    def is_new(self, finding: Finding) -> bool:
        """Return True unless the baseline has the finding. Without one, all are new."""
        return self.baseline is None or finding.id in self.baseline.new_urls

    def sorted_findings(self) -> list[Finding]:
        """Return findings most severe first, then by check ID and location."""
        return sorted(
            self.findings,
            key=lambda f: (f.severity.rank, f.check_id, f.affected_url, f.affected_component or ""),
        )

    def findings_by_severity(self) -> dict[str, list[Finding]]:
        """Return findings grouped by severity, most severe first."""
        groups: dict[str, list[Finding]] = {severity.value: [] for severity in Severity}
        for finding in self.findings:
            groups[finding.severity.value].append(finding)
        return groups

    def summary_counts(self) -> dict[str, int]:
        """Return the number of findings per severity, most severe first."""
        counts = Counter(finding.severity for finding in self.findings)
        return {severity.value: counts[severity] for severity in Severity}
