"""Tests for SARIF reports. The rules come from the SARIF standard and GitHub's documentation."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

import pytest

from zelythion.models import (
    BaselineComparison,
    Confidence,
    DetectionMethod,
    Evidence,
    Finding,
    OWASPMapping,
    ScanResult,
    ScanStats,
    Severity,
)
from zelythion.reporting import generate_sarif_report

TARGET = "https://example.com/"
A = f"{TARGET}a"


def _finding(url: str = TARGET, **fields: object) -> Finding:
    values: dict[str, object] = {
        "check_id": "HDR-001",
        "title": "Missing header",
        "description": "d",
        "severity": Severity.medium,
        "confidence": Confidence.confirmed,
        "detection_method": DetectionMethod.passive_header,
        "affected_url": url,
        "affected_component": "Some-Header",
        "evidence": Evidence(summary="It is missing.", observed_value="none"),
        "remediation": "Add it.",
        "scanner_version": "0",
    }
    return Finding.model_validate(values | fields)


def _run(*findings: Finding, **fields: object) -> dict[str, Any]:
    values: dict[str, object] = {
        "scanner_version": "0",
        "target": TARGET,
        "scan_profile": "passive",
        "started_at": datetime(2026, 1, 2, 3, 4, tzinfo=UTC),
        "findings": list(findings),
        "stats": ScanStats(pages_discovered=1),
    }
    report = json.loads(generate_sarif_report(ScanResult.model_validate(values | fields)))
    assert report["version"] == "2.1.0"
    run: dict[str, Any] = report["runs"][0]
    return run


def _uris(result: dict[str, Any]) -> list[str]:
    return [loc["physicalLocation"]["artifactLocation"]["uri"] for loc in result["locations"]]


class TestLocations:
    @pytest.mark.parametrize(
        ("url", "path"),
        [
            ("https://example.com/", "example.com/"),
            ("https://example.com/a/b?q=1", "example.com/a/b"),
            ("http://localhost:3000/a", "localhost%3A3000/a"),
            ("http://[::1]:80/a", "%5B%3A%3A1%5D%3A80/a"),
            ("https://example.com/a%zz%20", "example.com/a%25zz%20"),
            ("https://example.com/a b/é", "example.com/a%20b/%C3%A9"),
        ],
    )
    def test_relative_path_that_starts_with_the_host(self, url: str, path: str) -> None:
        result = _run(_finding(url))["results"][0]
        assert _uris(result) == [path]
        assert ":" not in path.split("/")[0]  # Would be read as a scheme.

    def test_limited_without_repetitions(self) -> None:
        others = [f"{TARGET}?p=1", *(f"{TARGET}{n}" for n in range(20))]
        result = _run(_finding(additional_urls=others))["results"][0]
        assert len(_uris(result)) == len(set(_uris(result))) == 10
        assert "and 21 other page(s)" in result["message"]["text"]


class TestFingerprints:
    def _prints(self, *findings: Finding) -> list[str]:
        results = _run(*findings)["results"]
        return [r["partialFingerprints"]["primaryLocationLineHash"] for r in results]

    def test_stable_while_the_problem_is_the_same(self) -> None:
        evidence = Evidence(summary="Other.", observed_value="other")
        changed = _finding(
            additional_urls=[f"{TARGET}b"], evidence=evidence, severity=Severity.high
        )
        assert self._prints(_finding()) == self._prints(changed)

    def test_new_page_does_not_take_over_an_alert(self) -> None:
        (before,) = self._prints(_finding(f"{TARGET}b"))
        assert self._prints(_finding(f"{TARGET}a"), _finding(f"{TARGET}b"))[1] == before

    def test_different_for_different_problems(self) -> None:
        findings = [
            _finding(),
            _finding(severity=Severity.low),
            _finding(check_id="HDR-002"),
            _finding(affected_component="Other"),
            _finding("https://example.com:8443/"),
            _finding(f"{TARGET}b"),
        ]
        assert len(set(self._prints(*findings))) == len(findings)


class TestSeverity:
    @pytest.mark.parametrize(
        ("severity", "level", "score"),
        [
            (Severity.critical, "error", (9.0, 10.0)),
            (Severity.high, "error", (7.0, 8.9)),
            (Severity.medium, "warning", (4.0, 6.9)),
            (Severity.low, "note", (0.1, 3.9)),
            (Severity.info, "note", None),
        ],
    )
    def test_level_and_score(
        self, severity: Severity, level: str, score: tuple[float, float] | None
    ) -> None:
        run = _run(_finding(severity=severity))
        assert run["results"][0]["level"] == level
        value = run["tool"]["driver"]["rules"][0]["properties"].get("security-severity")
        assert (value is None) == (score is None)
        assert score is None or score[0] <= float(value) <= score[1]

    def test_rule_has_the_score_of_its_worst_finding(self) -> None:
        run = _run(_finding(severity=Severity.low), _finding(severity=Severity.high))
        (rule,) = run["tool"]["driver"]["rules"]
        assert rule["properties"]["security-severity"] == "8.0"
        assert [r["level"] for r in run["results"]] == ["error", "note"]


class TestContent:
    def test_rules_match_their_results(self) -> None:
        owasp = OWASPMapping(category_id="A02", category_name="x")
        run = _run(
            _finding(check_id="TLS-001", severity=Severity.high),
            _finding(cwe_ids=[79], owasp=owasp, references=["https://r.example"]),
        )
        rules = run["tool"]["driver"]["rules"]
        for result in run["results"]:
            assert rules[result["ruleIndex"]]["id"] == result["ruleId"]
        assert rules[1]["properties"]["tags"] == [
            "security",
            "external/cwe/cwe-079",
            "OWASP-A02-2025",
        ]
        assert rules[1]["help"]["text"].endswith("\n\nhttps://r.example")

    def test_rule_is_not_named_after_one_finding(self) -> None:
        run = _run(
            _finding(check_id="CKI-001", title="Cookie 'id' is bad"), _finding(check_id="XX-001")
        )
        names = [r["shortDescription"]["text"] for r in run["tool"]["driver"]["rules"]]
        assert names == ["Cookie missing Secure flag", "Missing header"]

    def test_text_from_the_target_cannot_make_links(self) -> None:
        evidence = Evidence(summary="s", observed_value="[click](https://evil.example)")
        link = "[click](https://evil.example)"
        finding = _finding(evidence=evidence, remediation=link, false_positive_notes=link)
        report = json.dumps(_run(finding, errors=[link], coverage_limitations=[link]))
        assert report.count("click") == report.count("\\\\[click\\\\](") == 5

    def test_secrets_in_urls_redacted(self) -> None:
        run = _run(_finding(f"{TARGET}?token=planted-value"))
        assert "planted-value" not in json.dumps(run)

    def test_no_findings(self) -> None:
        run = _run()
        assert run["results"] == run["tool"]["driver"]["rules"] == []
        assert run["automationDetails"]["id"] == "zelythion/example.com/"

    def test_incomplete_scan_says_so(self) -> None:
        (complete,) = _run()["invocations"]
        assert complete["executionSuccessful"] is True
        (invocation,) = _run(timed_out=True, errors=["e"])["invocations"]
        assert invocation["executionSuccessful"] is False
        texts = [n["message"]["text"] for n in invocation["toolExecutionNotifications"]]
        assert texts[0] == "e"
        assert "timed_out" in texts[1]

    def test_notifications_tell_gaps_from_general_limits(self) -> None:
        (invocation,) = _run(urls_not_visited=3, coverage_limitations=["l"])["invocations"]
        levels = [n["level"] for n in invocation["toolExecutionNotifications"]]
        assert levels == ["warning", "note"]

    def test_baseline_state(self) -> None:
        known, new = _finding(), _finding(check_id="HDR-002")
        assert "baselineState" not in _run(known)["results"][0]
        baseline = BaselineComparison(
            scan_id="x",
            started_at=datetime(2026, 1, 1, tzinfo=UTC),
            new_urls={new.id: [TARGET]},
            resolved=[],
        )
        results = _run(known, new, baseline=baseline)["results"]
        assert [r["baselineState"] for r in results] == ["unchanged", "new"]
