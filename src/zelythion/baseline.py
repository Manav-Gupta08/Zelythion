"""
Comparison of a scan with an earlier one.

The baseline is a JSON report of the same site. Comparing with it separates new
findings from known ones, so that a pipeline can fail on new problems only.

A finding is known only if the baseline has the same check and component on every
page it affects, with at least the same severity. When in doubt it counts as new:
a second directory listing must not hide behind one that was accepted earlier.
Observed values are not compared, because they change without the problem changing,
such as the days until a certificate expires.
"""

from __future__ import annotations

import urllib.parse
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path

from pydantic import BaseModel, Field, ValidationError

from zelythion.models import (
    BaselineComparison,
    Finding,
    ResolvedFinding,
    ScanResult,
    ScanStatus,
    Severity,
)
from zelythion.scope import DEFAULT_PORTS, effective_port
from zelythion.utils import redact_url_query_params

_SUPPORTED_SCHEMA = "1."


class _ReportedFinding(BaseModel):
    check_id: str
    title: str
    severity: Severity
    affected_url: str
    additional_urls: list[str] = Field(default_factory=list)
    affected_component: str | None = None

    @property
    def problem(self) -> tuple[str, str | None]:
        return self.check_id, self.affected_component


class Baseline(BaseModel):
    """The parts of a JSON report that are needed to compare another scan with it."""

    schema_version: str
    scan_id: str
    target: str
    status: ScanStatus
    started_at: datetime
    authenticated: bool = False
    rendered: bool = False
    findings: list[_ReportedFinding]

    @classmethod
    def load(cls, path: Path, target: str) -> Baseline:
        """
        Read a JSON report of an earlier scan of the same site.

        Raises:
            OSError: If the file cannot be read.
            ValueError: If it is not a JSON report, or is one of another site.
        """
        try:
            baseline = cls.model_validate_json(path.read_bytes())
        except ValidationError:
            raise ValueError(f"{path} is not a JSON report of Zelythion.") from None
        if not baseline.schema_version.startswith(_SUPPORTED_SCHEMA):
            raise ValueError(
                f"{path} has the unsupported schema version {baseline.schema_version}."
            )
        if _site(baseline.target) != _site(target):
            raise ValueError(f"{path} is a report of another site: {baseline.target}")
        return baseline

    def compare(self, result: ScanResult) -> ScanResult:
        """Return the result with a comparison to this baseline added."""
        known: dict[tuple[str, str | None], dict[str, int]] = {}
        for old in self.findings:
            ranks = known.setdefault(old.problem, {})
            for url in _urls(old):
                ranks[url] = min(old.severity.rank, ranks.get(url, old.severity.rank))

        new_urls: dict[str, list[str]] = {}
        for finding in result.findings:
            ranks = known.get((finding.check_id, finding.affected_component), {})
            worst = finding.severity.rank
            if urls := [url for url in _urls(finding) if ranks.get(url, worst + 1) > worst]:
                new_urls[finding.id] = urls

        comparison = BaselineComparison(
            scan_id=self.scan_id,
            started_at=self.started_at,
            new_urls=new_urls,
            resolved=self._resolved(result),
        )
        return result.model_copy(
            update={
                "baseline": comparison,
                "coverage_limitations": [*result.coverage_limitations, *self._caveats(result)],
            }
        )

    def _resolved(self, result: ScanResult) -> list[ResolvedFinding]:
        """List problems that are gone. A scan that stopped early cannot tell."""
        if result.status != ScanStatus.complete:
            return []
        present = {(finding.check_id, finding.affected_component) for finding in result.findings}
        gone: dict[tuple[str, str | None], _ReportedFinding] = {}
        for old in sorted(self.findings, key=lambda old: old.severity.rank):
            if old.problem not in present:
                gone.setdefault(old.problem, old)
        return [
            ResolvedFinding(
                check_id=old.check_id,
                title=old.title,
                severity=old.severity,
                affected_url=old.affected_url,
                affected_component=old.affected_component,
            )
            for old in gone.values()
        ]

    def _caveats(self, result: ScanResult) -> Iterator[str]:
        if self.status != ScanStatus.complete:
            yield (
                "The baseline scan was incomplete, so findings reported as new may have "
                "existed before."
            )
        if (self.authenticated, self.rendered) != (result.authenticated, result.rendered):
            yield (
                "The baseline scan used different settings for the login or for rendering, so "
                "the scans may have seen different pages."
            )


def _site(url: str) -> tuple[str | None, int | None]:
    """Return host and port. As in the scan scope, ports 80 and 443 are one site."""
    parsed = urllib.parse.urlparse(url)
    port = effective_port(parsed)
    return parsed.hostname, None if port in DEFAULT_PORTS.values() else port


def _urls(finding: Finding | _ReportedFinding) -> list[str]:
    # Redacted as in the JSON report, so that both sides are written the same way.
    urls = [finding.affected_url, *finding.additional_urls]
    return [redact_url_query_params(url) for url in urls]
