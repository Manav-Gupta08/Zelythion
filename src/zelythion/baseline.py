"""
Comparison of a scan with an earlier one.

The baseline is a JSON report of the same site. Comparing with it separates new
findings from known ones, so that a pipeline can fail on new problems only.

A finding is known only if the baseline has the same check and component on every
page it affects, with at least the same severity. When in doubt it counts as new:
a second directory listing must not hide behind one that was accepted earlier.
Observed values are compared only for checks whose component does not tell different
problems apart. Others change without the problem changing, such as the days until a
certificate expires.

A site without any HTTPS is the exception. That is one problem, however many pages there
are. If either scan saw a page over HTTPS, pages without it are compared one by one.

A finding is gone only from pages that this scan has seen. A page that did not load, or
that was beyond a limit, may still have the problem.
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
from zelythion.utils import display_url, redact_url_query_params

_SUPPORTED_SCHEMA = "1."

# These checks have one component for everything that they find.
_COMPARED_BY_VALUE = frozenset({"DSC-002", "DSC-004", "HDR-008"})

# These describe the whole site if it has no HTTPS, although they are observed page by page.
_SITE_WIDE = frozenset({"TLS-001", "TLS-002"})

# These also run on script files, on which the other checks see nothing.
_RUN_ON_SCRIPTS = frozenset({"SEC-001"})

_Problem = tuple[str, str | None, str | None]


class _ReportedEvidence(BaseModel):
    observed_value: str | None = None


class _ReportedFinding(BaseModel):
    check_id: str = Field(pattern=r"^[A-Z]{2,6}-[0-9]{3,5}$")
    title: str
    severity: Severity
    affected_url: str
    additional_urls: list[str] = Field(default_factory=list)
    affected_component: str | None = None
    evidence: _ReportedEvidence = Field(default_factory=_ReportedEvidence)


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
            raise ValueError(f"{path} is a report of another site: {display_url(baseline.target)}")
        return baseline

    def compare(self, result: ScanResult) -> ScanResult:
        """Return the result with a comparison to this baseline added."""
        known: dict[_Problem, dict[str, int]] = {}
        for old in self.findings:
            ranks = known.setdefault(_problem(old), {})
            for url in _urls(old):
                ranks[url] = min(old.severity.rank, ranks.get(url, old.severity.rank))

        site_wide = frozenset() if self._has_https(result) else _SITE_WIDE
        new_urls: dict[str, list[str]] = {}
        for finding in result.findings:
            ranks = known.get(_problem(finding), {})
            worst = finding.severity.rank
            if finding.check_id in site_wide and min(ranks.values(), default=worst + 1) <= worst:
                continue
            if urls := [url for url in _urls(finding) if ranks.get(url, worst + 1) > worst]:
                new_urls[finding.id] = urls

        resolved, unchecked = self._gone(result, site_wide)
        comparison = BaselineComparison(
            scan_id=self.scan_id,
            started_at=self.started_at,
            new_urls=new_urls,
            resolved=resolved,
            unchecked=unchecked,
        )
        return result.model_copy(
            update={
                "baseline": comparison,
                "coverage_limitations": [*result.coverage_limitations, *self._caveats(result)],
            }
        )

    def _has_https(self, result: ScanResult) -> bool:
        """Return True if either scan saw a page of the site over HTTPS."""
        urls = [self.target, result.target, *result.checked_urls]
        for old in self.findings:
            urls += _urls(old)
        for finding in result.findings:
            urls += _urls(finding)
        return any(url.lower().startswith("https:") for url in urls)

    def _gone(
        self, result: ScanResult, site_wide: frozenset[str]
    ) -> tuple[list[ResolvedFinding], int]:
        """Return the problems that are gone, and the number of those that may still exist."""
        present: dict[_Problem, set[str]] = {}
        for finding in result.findings:
            present.setdefault(_problem(finding), set()).update(_urls(finding))
        # Without the login or the browser of the baseline scan, pages can look different.
        comparable = (
            result.status == ScanStatus.complete
            and result.authenticated >= self.authenticated
            and result.rendered >= self.rendered
        )
        checked = {redact_url_query_params(url) for url in result.checked_urls if comparable}
        scripts = {redact_url_query_params(url) for url in result.searched_scripts if comparable}

        def was_checked(old: _ReportedFinding, url: str) -> bool:
            return url in checked or (old.check_id in _RUN_ON_SCRIPTS and url in scripts)

        missing: dict[_Problem, tuple[_ReportedFinding, dict[str, None]]] = {}
        for old in sorted(self.findings, key=lambda old: old.severity.rank):
            problem = _problem(old)
            if old.check_id in site_wide and problem in present:
                continue
            _, urls = missing.setdefault(problem, (old, {}))
            urls.update(dict.fromkeys(u for u in _urls(old) if u not in present.get(problem, ())))

        resolved = [
            ResolvedFinding(
                check_id=old.check_id,
                title=old.title,
                severity=old.severity,
                urls=gone,
                affected_component=old.affected_component,
            )
            for old, urls in missing.values()
            if (gone := [url for url in urls if was_checked(old, url)])
        ]
        unchecked = sum(
            any(not was_checked(old, url) for url in urls) for old, urls in missing.values()
        )
        return resolved, unchecked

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


def _problem(finding: Finding | _ReportedFinding) -> _Problem:
    by_value = finding.check_id in _COMPARED_BY_VALUE
    value = finding.evidence.observed_value if by_value else None
    return finding.check_id, finding.affected_component, value


def _urls(finding: Finding | _ReportedFinding) -> list[str]:
    # Redacted as in the JSON report, so that both sides are written the same way.
    urls = [finding.affected_url, *finding.additional_urls]
    return [redact_url_query_params(url) for url in urls]
