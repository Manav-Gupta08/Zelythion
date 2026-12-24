"""Tests for settings files. No scan is run, only its configuration is checked."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from zelythion import cli
from zelythion.config import OutputFormat, ScanConfig
from zelythion.orchestrator import ScanOrchestrator

TARGET = "https://example.com/"


class _StopError(Exception):
    pass


@pytest.fixture()
def configs(monkeypatch: pytest.MonkeyPatch) -> list[ScanConfig]:
    """Collect the configurations of scans, which are not run."""
    started: list[ScanConfig] = []

    def record(config: ScanConfig) -> ScanOrchestrator:
        started.append(config)
        raise _StopError

    monkeypatch.setattr(cli, "ScanOrchestrator", record)
    return started


def _scan(tmp_path: Path, settings: str, *options: str) -> Any:
    path = tmp_path / "zelythion.toml"
    path.write_text(settings, encoding="utf-8")
    return CliRunner().invoke(cli.app, ["scan", TARGET, "--yes", "--config", str(path), *options])


def test_every_kind_of_setting(tmp_path: Path, configs: list[ScanConfig]) -> None:
    login = tmp_path / "login.txt"
    login.write_text("Cookie: id=1")
    settings = f"""
        format = "html"
        max-pages = 7
        depth = 0
        rate = 9
        timeout = 2.5
        exclude = ["/admin", "/reports/*"]
        auth-header = ['@{login}']
        verbose = true
    """
    _scan(tmp_path, settings)
    (config,) = configs
    assert config.output_format == OutputFormat.html
    assert (config.max_pages, config.max_depth) == (7, 0)
    assert (config.requests_per_second, config.timeout) == (9.0, 2.5)
    assert config.exclude == ("/admin", "/reports/*")
    assert list(config.auth_headers) == ["cookie"]
    assert config.verbose
    assert config.max_scan_duration == 300  # Not in the file, so the normal default.


def test_command_line_wins_wherever_it_stands(tmp_path: Path, configs: list[ScanConfig]) -> None:
    settings = 'max-pages = 7\ndepth = 1\nexclude = ["/a"]'
    _scan(tmp_path, settings, "--max-pages", "9", "--exclude", "/b")
    path = str(tmp_path / "zelythion.toml")
    CliRunner().invoke(cli.app, ["scan", "--max-pages", "9", TARGET, "-c", path, "--yes"])
    assert [(c.max_pages, c.max_depth) for c in configs] == [(9, 1), (9, 1)]
    assert configs[0].exclude == ("/b",)


@pytest.mark.parametrize(
    ("settings", "message"),
    [
        ("max-pages = ", "not valid TOML"),
        ("max_pages = 5", "unknown setting max_pages"),
        ('config = "x"', "unknown setting config"),
        ("[scan]\ndepth = 1", "unknown setting scan"),
        ("yes = true", "yes can only be given on the command line"),
        ("lab-mode = true", "lab-mode can only be given on the command line"),
        ("insecure = true", "insecure can only be given on the command line"),
        ("max-pages = 2.5", "max-pages must be a whole number"),
        ("max-pages = true", "max-pages must be a whole number"),
        ('rate = "5"', "rate must be a number"),
        ('render = "no"', "render must be true or false"),
        ('exclude = "/admin"', "exclude must be a list of strings"),
        ("exclude = [1]", "exclude must be a list of strings"),
        ("format = 1", "format must be one of text, json, html, sarif"),
        ("output = 1", "output must be a string"),
        ('auth-header = ["Cookie: id=planted"]', "auth-header must name a file"),
    ],
)
def test_invalid_settings_rejected(
    tmp_path: Path, configs: list[ScanConfig], settings: str, message: str
) -> None:
    result = _scan(tmp_path, settings)
    assert result.exit_code == 10
    assert message in " ".join(result.output.split())
    assert "planted" not in result.output
    assert configs == []


@pytest.mark.parametrize(
    ("settings", "expected"),
    [
        ("max-pages = 501", "a whole number from 1 to 500"),
        ("rate = 0", "a number from 0.1 to 50"),
        ("rate = nan", "a number from 0.1 to 50"),
        (f"rate = 1{'0' * 400}", "a number from 0.1 to 50"),
        ('format = "pdf"', "one of text, json, html, sarif"),
    ],
)
def test_limits_apply_to_settings(
    tmp_path: Path, configs: list[ScanConfig], settings: str, expected: str
) -> None:
    result = _scan(tmp_path, settings)
    assert result.exit_code == 10  # Not 2, which stands for critical findings.
    assert f"must be {expected}" in " ".join(result.output.split())
    assert configs == []


def test_switches_can_be_turned_off(tmp_path: Path, configs: list[ScanConfig]) -> None:
    _scan(tmp_path, "verbose = true\nrender = true", "--no-verbose", "--no-render")
    assert [(config.verbose, config.render) for config in configs] == [(False, False)]


@pytest.mark.parametrize(
    ("settings", "options", "expected"),
    [
        ('format = "json"', ["-o", "x.html"], OutputFormat.html),
        ('format = "json"', ["-o", "x.unknown"], OutputFormat.json),
        ('format = "json"', ["-o", "x.html", "-f", "sarif"], OutputFormat.sarif),
        ('format = "json"\noutput = "x.html"', [], OutputFormat.json),
        ('output = "x.html"', [], OutputFormat.html),
    ],
)
def test_format(
    tmp_path: Path,
    configs: list[ScanConfig],
    settings: str,
    options: list[str],
    expected: OutputFormat,
) -> None:
    _scan(tmp_path, settings, *options)
    assert [config.output_format for config in configs] == [expected]


def test_byte_order_mark(tmp_path: Path, configs: list[ScanConfig]) -> None:
    _scan(tmp_path, "\ufeffmax-pages = 7")
    assert configs[0].max_pages == 7


def test_missing_file(configs: list[ScanConfig]) -> None:
    result = CliRunner().invoke(cli.app, ["scan", TARGET, "--yes", "-c", "/no/such/file"])
    assert result.exit_code == 10
    assert "Cannot read the settings" in result.output
    assert configs == []


def test_authorization_is_still_asked_for(tmp_path: Path, configs: list[ScanConfig]) -> None:
    path = tmp_path / "zelythion.toml"
    path.write_text("depth = 1")
    result = CliRunner().invoke(cli.app, ["scan", TARGET, "-c", str(path)], input="n\n")
    assert result.exit_code == 10
    assert configs == []
