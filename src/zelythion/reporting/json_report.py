"""
Zelythion JSON report generation.

Produces a machine-readable JSON report from a ScanResult.

Design decisions:
- Findings are sorted by severity, then check ID and location, so that reports
  of two scans can be compared.
- Secrets are redacted by the finding models on construction. URLs and headers
  are redacted once more here, as a final safety net.
- A scan with zero findings is represented explicitly, not as an absent key.
- Timestamps are always ISO-8601 UTC strings.
- The schema version field allows consumers to detect breaking changes.
- Float values are rounded to 2 decimal places to avoid floating-point noise.
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any

from zelythion.models import (
    BaselineComparison,
    Evidence,
    Finding,
    HttpEvidence,
    OWASPMapping,
    ScanResult,
)
from zelythion.utils import redact_headers, redact_url_query_params

# The major version changes when existing fields change meaning or are removed,
# the minor version when fields are added.
REPORT_SCHEMA_VERSION = "1.4"


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def generate_json_report(result: ScanResult, indent: int = 2) -> str:
    """
    Serialise a ScanResult to a JSON string.

    Args:
        result: The completed scan result.
        indent: JSON indentation spaces (default 2).

    Returns:
        JSON string. Never raises on a valid ScanResult.
    """
    return json.dumps(_build_report_document(result), indent=indent, ensure_ascii=False)


def generate_json_report_to_file(result: ScanResult, path: str, indent: int = 2) -> None:
    """
    Write a JSON report to a file.

    Args:
        result: The completed scan result.
        path: Destination file path.
        indent: JSON indentation spaces.

    Raises:
        OSError: If the file cannot be written.
    """
    content = generate_json_report(result, indent=indent)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(content)


# ---------------------------------------------------------------------------
# Internal serialisation helpers
# ---------------------------------------------------------------------------


def _build_report_document(result: ScanResult) -> dict[str, Any]:
    """Build the top-level report dictionary."""
    return {
        "schema_version": REPORT_SCHEMA_VERSION,
        "scan_id": result.scan_id,
        "scanner_version": result.scanner_version,
        "target": redact_url_query_params(result.target),
        "scan_profile": result.scan_profile,
        "authenticated": result.authenticated,
        "rendered": result.rendered,
        "status": result.status.value,
        "started_at": _fmt_dt(result.started_at),
        "completed_at": _fmt_dt(result.completed_at),
        "duration_seconds": round(result.stats.duration_seconds, 2),
        "timed_out": result.timed_out,
        "cancelled": result.cancelled,
        "stats": _serialise_stats(result),
        "summary": _build_summary(result),
        "baseline": _serialise_baseline(result),
        "findings": [
            _serialise_finding(f) | _serialise_novelty(f, result.baseline)
            for f in result.sorted_findings()
        ],
        "errors": result.errors,
        "coverage_limitations": result.coverage_limitations,
    }


def _serialise_stats(result: ScanResult) -> dict[str, Any]:
    return {
        "total_requests": result.stats.total_requests,
        "pages_discovered": result.stats.pages_discovered,
        "checks_executed": result.stats.checks_executed,
        "checks_skipped": result.stats.checks_skipped,
        "errors": result.stats.errors,
    }


def _build_summary(result: ScanResult) -> dict[str, Any]:
    return {
        "total_findings": len(result.findings),
        "by_severity": result.summary_counts(),
    }


def _serialise_baseline(result: ScanResult) -> dict[str, Any] | None:
    if result.baseline is None:
        return None
    new = len(result.baseline.new_urls)
    return {
        "scan_id": result.baseline.scan_id,
        "started_at": _fmt_dt(result.baseline.started_at),
        "new_findings": new,
        "known_findings": len(result.findings) - new,
        "unchecked_findings": result.baseline.unchecked,
        "resolved": [finding.model_dump(mode="json") for finding in result.baseline.resolved],
    }


def _serialise_novelty(f: Finding, baseline: BaselineComparison | None) -> dict[str, Any]:
    """Say whether a finding is new. Both fields are null without a baseline."""
    if baseline is None:
        return {"is_new": None, "new_urls": None}
    return {"is_new": f.id in baseline.new_urls, "new_urls": baseline.new_urls.get(f.id, [])}


def _serialise_finding(f: Finding) -> dict[str, Any]:
    return {
        "id": f.id,
        "check_id": f.check_id,
        "title": f.title,
        "description": f.description,
        "severity": f.severity.value,
        "confidence": f.confidence.value,
        "status": f.status.value,
        "detection_method": f.detection_method.value,
        "owasp": _serialise_owasp(f.owasp),
        "cwe_ids": f.cwe_ids,
        "affected_url": redact_url_query_params(f.affected_url),
        "additional_urls": [redact_url_query_params(url) for url in f.additional_urls],
        "affected_component": f.affected_component,
        "evidence": _serialise_evidence(f.evidence),
        "remediation": f.remediation,
        "references": f.references,
        "false_positive_notes": f.false_positive_notes,
        "timestamp": _fmt_dt(f.timestamp),
        "scanner_version": f.scanner_version,
    }


def _serialise_owasp(owasp: OWASPMapping | None) -> dict[str, str] | None:
    if owasp is None:
        return None
    return {
        "edition": owasp.edition,
        "category_id": owasp.category_id,
        "category_name": owasp.category_name,
    }


def _serialise_evidence(ev: Evidence) -> dict[str, Any]:
    return {
        "summary": ev.summary,
        "observed_value": ev.observed_value,
        "expected_value": ev.expected_value,
        "http": _serialise_http_evidence(ev.http),
        "extra": ev.extra,
    }


def _serialise_http_evidence(http: HttpEvidence | None) -> dict[str, Any] | None:
    if http is None:
        return None
    return {
        "url": redact_url_query_params(http.url),
        "method": http.method,
        "status_code": http.status_code,
        "request_headers": redact_headers(http.request_headers),
        "response_headers": redact_headers(http.response_headers),
        "response_excerpt": http.response_excerpt,
        "response_time_ms": (
            round(http.response_time_ms, 2) if http.response_time_ms is not None else None
        ),
    }


def _fmt_dt(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
