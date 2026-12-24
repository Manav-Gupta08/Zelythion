"""
Tests for the command line interface.

The scan itself runs against a mock site, so these cover argument handling,
output routing, and exit codes. No network requests are made.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from zelythion import __version__, browser, cli
from zelythion.checks import ALL_CHECKS
from zelythion.config import ScanConfig
from zelythion.models import Finding, ScanResult, ScanStats, Severity
from zelythion.orchestrator import ScanOrchestrator

TARGET = "https://example.com/"

runner = CliRunner()


class MockSite:
    """Answers every scan in a test and records the configurations used."""

    def __init__(self) -> None:
        self.respond: Callable[[httpx.Request], httpx.Response] = lambda request: httpx.Response(
            200 if request.url.scheme == "https" else 404, headers={"content-type": "text/html"}
        )
        self.configs: list[ScanConfig] = []

    def orchestrator(self, config: ScanConfig) -> ScanOrchestrator:
        self.configs.append(config)
        return ScanOrchestrator(
            config, transport=httpx.MockTransport(lambda request: self.respond(request))
        )


class _RecordOnly:
    """Stands in for the orchestrator where the scan itself does not matter."""

    def __init__(self, configs: list[ScanConfig]) -> None:
        self._configs = configs

    def __call__(self, config: ScanConfig) -> ScanOrchestrator:
        self._configs.append(config)
        raise KeyboardInterrupt


@pytest.fixture()
def site(monkeypatch: pytest.MonkeyPatch) -> MockSite:
    mock = MockSite()
    monkeypatch.setattr(cli, "ScanOrchestrator", mock.orchestrator)
    return mock


class TestOutput:
    def test_text_summary(self, site: MockSite) -> None:
        result = runner.invoke(cli.app, ["scan", TARGET, "--yes"])
        assert result.exit_code == 0
        assert "Scan complete" in result.stdout
        assert "HDR-001" in result.stdout

    @pytest.mark.usefixtures("site")
    def test_json_on_stdout_is_nothing_but_json(self) -> None:
        result = runner.invoke(cli.app, ["scan", TARGET, "--yes", "-v", "--format", "json"])
        report = json.loads(result.stdout)
        assert report["target"] == TARGET
        assert "Starting scan" in result.stderr

    def test_long_values_and_markup_survive_in_json(self, site: MockSite) -> None:
        server = "nginx/1.0 [bold]" + "x" * 300 + "[/bold]"
        site.respond = lambda request: httpx.Response(200, headers={"server": server})
        result = runner.invoke(cli.app, ["scan", TARGET, "--yes", "--format", "json"])
        observed = [f["evidence"]["observed_value"] for f in json.loads(result.stdout)["findings"]]
        assert server in observed

    @pytest.mark.usefixtures("site")
    def test_html_on_stdout(self) -> None:
        result = runner.invoke(cli.app, ["scan", TARGET, "--yes", "--format", "html"])
        assert result.stdout.startswith("<!DOCTYPE html>")
        assert result.stdout.rstrip().endswith("</html>")

    @pytest.mark.usefixtures("site")
    @pytest.mark.parametrize(
        ("filename", "options", "expected"),
        [
            ("report.json", [], '{\n  "schema_version"'),
            ("report.html", [], "<!DOCTYPE html>"),
            ("report.sarif", [], '{\n  "$schema"'),
            ("report.txt", [], "Scan complete"),
            ("report", ["--format", "html"], "<!DOCTYPE html>"),
            ("report.html", ["--format", "json"], '{\n  "schema_version"'),
        ],
    )
    def test_file_format_from_option_or_extension(
        self, tmp_path: Path, filename: str, options: list[str], expected: str
    ) -> None:
        path = tmp_path / filename
        result = runner.invoke(cli.app, ["scan", TARGET, "--yes", "-o", str(path), *options])
        assert result.exit_code == 0
        assert path.read_text(encoding="utf-8").startswith(expected)
        assert "Scan complete" in result.stdout

    def test_target_controlled_markup_is_shown_literally(self, site: MockSite) -> None:
        site.respond = lambda request: httpx.Response(200, headers={"set-cookie": "[/red][x]=1"})
        result = runner.invoke(cli.app, ["scan", TARGET, "--yes"])
        assert "Cookie '[/red][x]' is missing" in result.stdout


class TestExitCodes:
    @pytest.mark.parametrize(
        ("severity", "expected"),
        [
            (Severity.critical, 2),
            (Severity.high, 1),
            (Severity.medium, 0),
            (Severity.low, 0),
            (Severity.info, 0),
        ],
    )
    def test_reflects_worst_severity(
        self, sample_finding: Finding, severity: Severity, expected: int
    ) -> None:
        finding = sample_finding.model_copy(update={"severity": severity})
        assert cli._exit_code(self._result(sample_finding, findings=[finding])) == expected

    def test_incomplete_scan_does_not_pass(self, sample_finding: Finding) -> None:
        assert cli._exit_code(self._result(sample_finding, timed_out=True)) == 11
        assert cli._exit_code(self._result(sample_finding, pages=0)) == 11

    def test_serious_finding_outranks_incomplete_scan(self, sample_finding: Finding) -> None:
        finding = sample_finding.model_copy(update={"severity": Severity.high})
        result = self._result(sample_finding, findings=[finding], timed_out=True)
        assert cli._exit_code(result) == 1

    def test_unreachable_target(self, site: MockSite) -> None:
        def refuse(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("refused")

        site.respond = refuse
        result = runner.invoke(cli.app, ["scan", TARGET, "--yes"])
        assert result.exit_code == 11
        assert "No findings" not in result.stdout
        assert "nothing was assessed" in result.stdout

    @staticmethod
    def _result(
        sample: Finding,
        findings: list[Finding] | None = None,
        pages: int = 1,
        timed_out: bool = False,
    ) -> ScanResult:
        return ScanResult(
            scanner_version=__version__,
            target=TARGET,
            scan_profile="passive",
            started_at=sample.timestamp,
            findings=findings or [],
            timed_out=timed_out,
            stats=ScanStats(pages_discovered=pages),
        )


class TestRejectedInput:
    @pytest.mark.parametrize(
        ("arguments", "message"),
        [
            (["http://127.0.0.1/"], "--lab-mode"),
            (["example.com"], "https://"),
            (["ftp://[/red]x"], "ftp"),
            ([TARGET, "--insecure"], "lab_mode"),
            ([TARGET, "-o", "/no/such/directory/report.json"], "Cannot write"),
        ],
    )
    def test_reported_before_any_scan(
        self, site: MockSite, arguments: list[str], message: str
    ) -> None:
        result = runner.invoke(cli.app, ["scan", *arguments, "--yes"])
        assert result.exit_code == 10
        assert message in result.stderr
        assert site.configs == []

    def test_rendering_without_the_extra(
        self, site: MockSite, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(browser, "is_available", lambda: False)
        result = runner.invoke(cli.app, ["scan", TARGET, "--yes", "--render"])
        assert result.exit_code == 10
        assert "pip install" in result.stderr
        assert "playwright install" in result.stderr
        assert site.configs == []

    def test_output_directory_rejected(self, site: MockSite, tmp_path: Path) -> None:
        result = runner.invoke(cli.app, ["scan", TARGET, "--yes", "-o", str(tmp_path)])
        assert result.exit_code == 10
        assert site.configs == []


class TestAuthorizationPrompt:
    def test_confirming_starts_the_scan(self, site: MockSite) -> None:
        result = runner.invoke(cli.app, ["scan", TARGET], input="y\n")
        assert result.exit_code == 0
        assert len(site.configs) == 1

    @pytest.mark.parametrize("answer", ["n\n", "\n", ""])
    def test_anything_else_does_not(self, site: MockSite, answer: str) -> None:
        result = runner.invoke(cli.app, ["scan", TARGET], input=answer)
        assert result.exit_code == 10
        assert "not confirmed" in result.stderr
        assert site.configs == []


class TestOptions:
    def test_passed_to_the_scan(self, site: MockSite) -> None:
        options = "--depth 1 --timeout 2 --max-pages 7 --max-duration 30 --rate 9 --max-requests 11"
        runner.invoke(cli.app, ["scan", TARGET, "--yes", *options.split()])
        config = site.configs[0]
        assert (config.max_depth, config.timeout, config.connect_timeout) == (1, 2.0, 2.0)
        assert (config.max_pages, config.max_requests) == (7, 11)
        assert (config.max_scan_duration, config.requests_per_second) == (30.0, 9.0)

    @pytest.mark.parametrize(("max_pages", "max_requests"), [(50, 200), (500, 1000)])
    def test_request_budget_grows_with_the_page_budget(
        self, site: MockSite, max_pages: int, max_requests: int
    ) -> None:
        runner.invoke(cli.app, ["scan", TARGET, "--yes", "--max-pages", str(max_pages)])
        assert site.configs[0].max_requests == max_requests

    @pytest.mark.parametrize(("max_pages", "max_requests"), [(10, 500), (100, 1000), (500, 2000)])
    def test_rendering_allows_for_the_requests_of_pages(
        self, site: MockSite, monkeypatch: pytest.MonkeyPatch, max_pages: int, max_requests: int
    ) -> None:
        monkeypatch.setattr(browser, "is_available", lambda: True)
        monkeypatch.setattr(cli, "ScanOrchestrator", _RecordOnly(site.configs))
        options = ["--render", "--max-pages", str(max_pages)]
        runner.invoke(cli.app, ["scan", TARGET, "--yes", *options])
        assert site.configs[0].render
        assert site.configs[0].max_requests == max_requests

    def test_active_profile_says_what_it_does(self, site: MockSite) -> None:
        result = runner.invoke(cli.app, ["scan", TARGET, "--yes", "--profile", "active"])
        assert "No active checks are implemented yet" in result.stderr

    def test_lab_mode_allows_local_targets(self, site: MockSite) -> None:
        result = runner.invoke(
            cli.app, ["scan", "http://localhost:3000/", "--yes", "--lab-mode", "--insecure"]
        )
        assert "Lab mode" in result.stderr
        assert site.configs[0].lab_mode
        assert not site.configs[0].verify_tls


class TestLogin:
    def test_header_passed_to_the_scan_but_never_printed(self, site: MockSite) -> None:
        result = runner.invoke(
            cli.app,
            ["scan", TARGET, "--yes", "-v", "--auth-header", "Cookie: sid=hidden-value"],
        )
        assert result.exit_code == 0
        assert site.configs[0].auth_headers["cookie"].get_secret_value() == "sid=hidden-value"
        assert "Scanning with a login (cookie)" in result.stderr
        assert "hidden" not in result.output

    def test_header_file(self, site: MockSite, tmp_path: Path) -> None:
        path = tmp_path / "login"
        path.write_text("Authorization: Bearer hidden-value\n", encoding="utf-8")
        runner.invoke(cli.app, ["scan", TARGET, "--yes", "--auth-header", f"@{path}"])
        assert list(site.configs[0].auth_headers) == ["authorization"]

    @pytest.mark.parametrize(
        "header", ["hidden", "Host: hidden", "Cookie: hidden\u00e9", "@/no/such/hidden-file"]
    )
    def test_invalid_header_rejected(self, site: MockSite, header: str) -> None:
        result = runner.invoke(cli.app, ["scan", TARGET, "--yes", "--auth-header", header])
        assert result.exit_code == 10
        assert "Error:" in result.stderr
        assert header.startswith("@") or "hidden" not in result.output
        assert site.configs == []

    def test_warns_about_unencrypted_targets(self, site: MockSite) -> None:
        arguments = ["scan", "http://example.com/", "--yes", "--auth-header", "Cookie: sid=1"]
        assert "sent unencrypted" in runner.invoke(cli.app, arguments).stderr

    def test_rejected_login_does_not_pass(self, site: MockSite) -> None:
        site.respond = lambda request: httpx.Response(401 if request.url.scheme == "https" else 404)
        result = runner.invoke(
            cli.app, ["scan", "https://example.com/", "--yes", "--auth-header", "Cookie: sid=1"]
        )
        assert "did not accept the supplied login" in result.stdout
        assert result.exit_code == 11

    def test_exclusions_passed_to_the_scan(self, site: MockSite) -> None:
        options = ["--exclude", "/admin", "--exclude", "*.pdf"]
        runner.invoke(cli.app, ["scan", TARGET, "--yes", *options])
        assert site.configs[0].exclude == ("/admin", "*.pdf")


class TestOtherCommands:
    def test_version(self) -> None:
        result = runner.invoke(cli.app, ["--version"])
        assert result.exit_code == 0
        assert result.stdout.strip() == f"Zelythion v{__version__}"

    def test_checks_list_shows_the_registry(self) -> None:
        result = runner.invoke(cli.app, ["checks", "list"])
        assert result.exit_code == 0
        for check in ALL_CHECKS:
            assert check.check_id in result.stdout
        assert f"{len(ALL_CHECKS)} available" in result.stdout
