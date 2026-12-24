"""
Zelythion SARIF report generation.

SARIF 2.1.0 is the exchange format for findings that code scanning services such as
GitHub's read. It was made for source files, so web pages need some translation:

- A location is the URL without its scheme and query, such as example.com/login.
  GitHub expects relative paths and rejects URIs with a scheme other than the
  repository's. The message contains the full URL.
- Services track a finding by its fingerprint. It covers the check, the component, and
  the first affected page, but no observed values, because those change without the
  problem changing. An alert that was dismissed must not cover another page.
- GitHub ranks by a score of the rule, not of the result. A rule gets the score of its
  most severe finding.

References:
  https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html
  https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning
"""

from __future__ import annotations

import hashlib
import json
import re
import urllib.parse
from collections import Counter
from typing import Any

from zelythion import __version__
from zelythion.checks import ALL_CHECKS
from zelythion.models import Confidence, Finding, ScanResult, ScanStatus, Severity
from zelythion.utils import redact_url_query_params

_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_INFORMATION_URI = "https://github.com/Manav-Gupta08/Zelythion"

_LEVELS = {
    Severity.critical: "error",
    Severity.high: "error",
    Severity.medium: "warning",
    Severity.low: "note",
    Severity.info: "note",
}

# Within the ranges that GitHub uses for each severity. Information has no score.
_SCORES = {
    Severity.critical: "9.5",
    Severity.high: "8.0",
    Severity.medium: "5.0",
    Severity.low: "2.0",
}

_PRECISION = {
    Confidence.confirmed: "high",
    Confidence.probable: "medium",
    Confidence.tentative: "low",
    Confidence.informational: "low",
}

# GitHub accepts no more locations per result. The message says how many there are.
_MAX_LOCATIONS = 10

# Required by GitHub. Pages have no lines, so every finding is at the start.
_REGION = {"startLine": 1, "startColumn": 1, "endLine": 1, "endColumn": 1}

_STRAY_PERCENT_RE = re.compile(r"%(?![0-9A-Fa-f]{2})")

_TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


def generate_sarif_report(result: ScanResult, indent: int = 2) -> str:
    """Serialise a ScanResult to a SARIF 2.1.0 string."""
    findings = result.sorted_findings()
    rules: dict[str, dict[str, Any]] = {}
    for finding in findings:  # Most severe first, which decides the score of a rule.
        rules.setdefault(finding.check_id, _rule(finding))
    rule_ids = list(rules)

    seen: Counter[str] = Counter()
    results = []
    for finding in findings:
        fingerprint = _fingerprint(finding)
        seen[fingerprint] += 1
        results.append(
            _result(finding, result)
            | {
                "ruleIndex": rule_ids.index(finding.check_id),
                "partialFingerprints": {
                    "primaryLocationLineHash": f"{fingerprint}:{seen[fingerprint]}"
                },
            }
        )

    run = {
        "tool": {
            "driver": {
                "name": "Zelythion",
                "semanticVersion": __version__,
                "informationUri": _INFORMATION_URI,
                "rules": list(rules.values()),
            }
        },
        # Keeps the findings of several sites in one repository apart.
        "automationDetails": {"id": f"zelythion/{_site(result.target)}/"},
        "invocations": [_invocation(result)],
        "results": results,
    }
    return json.dumps(
        {"$schema": _SCHEMA, "version": "2.1.0", "runs": [run]}, indent=indent, ensure_ascii=False
    )


def _rule(finding: Finding) -> dict[str, Any]:
    # A finding can name one cookie or host, but the rule stands for all of them.
    check = next((check for check in ALL_CHECKS if check.check_id == finding.check_id), None)
    tags = ["security", *(f"external/cwe/cwe-{cwe:03d}" for cwe in finding.cwe_ids)]
    if finding.owasp:
        tags.append(f"OWASP-{finding.owasp.category_id}-{finding.owasp.edition}")
    properties: dict[str, Any] = {"tags": tags, "precision": _PRECISION[finding.confidence]}
    if finding.severity in _SCORES:
        properties["security-severity"] = _SCORES[finding.severity]
    help_text = "\n\n".join(
        part
        for part in (
            check.description if check else finding.description,
            finding.false_positive_notes and f"False positives: {finding.false_positive_notes}",
            "\n".join(finding.references),
        )
        if part
    )
    return {
        "id": finding.check_id,
        "shortDescription": {"text": check.name if check else finding.title},
        "fullDescription": {"text": (check.description if check else finding.description)[:1024]},
        "help": {"text": _plain(help_text)},
        "defaultConfiguration": {"level": _LEVELS[finding.severity]},
        "properties": properties,
    }


def _result(finding: Finding, scan: ScanResult) -> dict[str, Any]:
    urls = [redact_url_query_params(u) for u in (finding.affected_url, *finding.additional_urls)]
    more = f" and {len(urls) - 1} other page(s)" if len(urls) > 1 else ""
    paths = list(dict.fromkeys(_path(url) for url in urls))
    # Services show the first sentence where space is short.
    text = f"{finding.title}. {finding.evidence.summary}\n\nFound at {urls[0]}{more}."
    if finding.affected_component:
        text += f"\nComponent: {finding.affected_component}"
    if finding.evidence.observed_value:
        text += f"\nObserved: {finding.evidence.observed_value}"
    text += f"\n\nRemediation: {finding.remediation}"
    result: dict[str, Any] = {
        "ruleId": finding.check_id,
        "level": _LEVELS[finding.severity],
        "message": {"text": _plain(text)},
        "locations": [
            {"physicalLocation": {"artifactLocation": {"uri": path}, "region": _REGION}}
            for path in paths[:_MAX_LOCATIONS]
        ],
    }
    if scan.baseline:
        result["baselineState"] = "new" if scan.is_new(finding) else "unchanged"
    return result


def _invocation(result: ScanResult) -> dict[str, Any]:
    messages = [("warning", text) for text in result.errors]
    if result.urls_not_visited:
        text = f"{result.urls_not_visited} URL(s) exceeded a limit and were not scanned."
        messages.append(("warning", text))
    if result.status != ScanStatus.complete:
        text = f"The scan is incomplete ({result.status.value}), so findings may be missing."
        messages.append(("error", text))
    messages += [("note", text) for text in result.coverage_limitations]
    invocation: dict[str, Any] = {
        "executionSuccessful": result.status == ScanStatus.complete,
        "startTimeUtc": result.started_at.strftime(_TIME_FORMAT),
        "toolExecutionNotifications": [
            {"level": level, "message": {"text": _plain(text)}} for level, text in messages
        ],
    }
    if result.completed_at:
        invocation["endTimeUtc"] = result.completed_at.strftime(_TIME_FORMAT)
    return invocation


def _fingerprint(finding: Finding) -> str:
    identity = (finding.check_id, finding.affected_component or "", _path(finding.affected_url))
    return hashlib.sha256("\0".join(identity).encode()).hexdigest()[:16]


def _site(url: str) -> str:
    """Return host and port, encoded because a colon would make the host look like a scheme."""
    return urllib.parse.quote(urllib.parse.urlsplit(url).netloc, safe="")


def _path(url: str) -> str:
    """Return a URL as a relative path that starts with the host."""
    path = urllib.parse.quote(urllib.parse.urlsplit(url).path or "/", safe="/%:@!$&'()*+,;=~")
    path = _STRAY_PERCENT_RE.sub("%25", path)
    return f"{_site(url)}{path}"


def _plain(text: str) -> str:
    """Escape brackets, which make links in SARIF messages: [text](url)."""
    return text.replace("\\", "\\\\").replace("[", "\\[").replace("]", "\\]")
