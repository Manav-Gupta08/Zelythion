"""
Zelythion CLI: entry point using Typer.

Commands:
    zelythion scan <URL>       Run a security scan against an authorized target.
    zelythion checks list      List all available security checks.
    zelythion --version        Print scanner version.

Reports go to stdout, and everything else (prompts, progress, warnings) goes to
stderr, so that `zelythion scan <URL> --format json | jq` works.
"""

from __future__ import annotations

import io
import logging
import sys
from enum import IntEnum
from pathlib import Path
from typing import Annotated, NoReturn

import typer
from pydantic import ValidationError
from rich.console import Console
from rich.logging import RichHandler
from rich.markup import escape
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table
from rich.text import Text

from zelythion import AUTHORIZATION_NOTICE, __version__, browser
from zelythion.auth import parse_auth_headers
from zelythion.baseline import Baseline
from zelythion.checks import ALL_CHECKS
from zelythion.config import OutputFormat, ScanConfig, ScanProfile
from zelythion.models import ScanResult, ScanStatus, Severity
from zelythion.orchestrator import ScanOrchestrator
from zelythion.reporting import generate_html_report, generate_json_report, generate_sarif_report
from zelythion.scope import ScopeError, ScopeValidator
from zelythion.settings import load_settings
from zelythion.utils import redact_text, redact_url_query_params

app = typer.Typer(
    name="zelythion",
    help="Zelythion: an evidence-driven web application security scanner.",
    add_completion=False,
    no_args_is_help=True,
)

checks_app = typer.Typer(
    name="checks",
    help="Manage and list security checks.",
    no_args_is_help=True,
)
app.add_typer(checks_app, name="checks")

console = Console()
err_console = Console(stderr=True)

_SEVERITY_COLOUR: dict[Severity, str] = {
    Severity.critical: "bold red",
    Severity.high: "red",
    Severity.medium: "yellow",
    Severity.low: "cyan",
    Severity.info: "dim",
}

_FORMAT_BY_SUFFIX: dict[str, OutputFormat] = {
    ".json": OutputFormat.json,
    ".html": OutputFormat.html,
    ".htm": OutputFormat.html,
    ".sarif": OutputFormat.sarif,
}

# Checks on the roadmap: (ID, name, OWASP category, mode).
_PLANNED_CHECKS: tuple[tuple[str, str, str, str], ...] = (
    ("INJ-001", "Reflected XSS indicator", "A05:2025", "Active"),
    ("INJ-002", "SQL error via probe", "A05:2025", "Active"),
    ("AUTH-001", "Authentication bypass probe", "A07:2025", "Active"),
)


class ExitCode(IntEnum):
    """Process exit codes, for gating CI pipelines."""

    ok = 0
    """The scan completed without critical or high severity findings."""

    high_findings = 1
    critical_findings = 2

    invalid_input = 10
    """The target or configuration was rejected, or authorization not confirmed."""

    scan_incomplete = 11
    """The scan failed or stopped early, or its report could not be written."""


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"Zelythion v{__version__}")
        raise typer.Exit()


# ---------------------------------------------------------------------------
# zelythion scan
# ---------------------------------------------------------------------------


def _is_from_command_line(context: typer.Context, name: str) -> bool:
    source = context.get_parameter_source(name)
    return source is not None and source.name == "COMMANDLINE"


def _config_callback(context: typer.Context, path: Path | None) -> Path | None:
    """Use the values of a settings file as defaults of the other options."""
    if path is not None:
        try:
            options = {
                option.removeprefix("--"): str(parameter.name)
                for parameter in context.command.params
                for option in parameter.opts
                if option.startswith("--")
            }
            context.default_map = load_settings(path, scan, options)
        except OSError as exc:
            _fail(f"Cannot read the settings: {exc}")
        except ValueError as exc:
            _fail(str(exc))
    return path


@app.command("scan")
def scan(
    context: typer.Context,
    target: Annotated[
        str,
        typer.Argument(help="Target URL to scan (must be an authorized target)."),
    ],
    _config_file: Annotated[
        Path | None,
        typer.Option(
            "--config",
            "-c",
            help="TOML file with settings, named like these options. Options win over it.",
            callback=_config_callback,
            is_eager=True,
            show_default=False,
        ),
    ] = None,
    profile: Annotated[
        ScanProfile,
        typer.Option(
            "--profile",
            "-p",
            help="Scan profile. No active checks exist yet, so both run the passive checks.",
        ),
    ] = ScanProfile.passive,
    output_format: Annotated[
        OutputFormat | None,
        typer.Option(
            "--format",
            "-f",
            help="Report format. Defaults to the --output file extension, or text.",
        ),
    ] = None,
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Write the report to this file."),
    ] = None,
    baseline_file: Annotated[
        Path | None,
        typer.Option(
            "--baseline",
            help="JSON report of an earlier scan of the same site. Findings that it already has "
            "do not affect the exit code.",
            show_default=False,
        ),
    ] = None,
    depth: Annotated[
        int,
        typer.Option("--depth", help="Maximum crawl depth.", min=0, max=10),
    ] = 2,
    timeout: Annotated[
        float,
        typer.Option("--timeout", help="Per-request timeout in seconds.", min=1.0, max=120.0),
    ] = 10.0,
    max_pages: Annotated[
        int,
        typer.Option("--max-pages", help="Maximum pages to crawl.", min=1, max=500),
    ] = 50,
    max_requests: Annotated[
        int | None,
        typer.Option(
            "--max-requests",
            help="Maximum HTTP requests, including redirects. [default: 200, or 2x --max-pages; "
            "with --render 500, or 10x --max-pages up to 2000]",
            min=1,
            max=2000,
            show_default=False,
        ),
    ] = None,
    max_duration: Annotated[
        float,
        typer.Option("--max-duration", help="Maximum scan time in seconds.", min=10.0, max=3600.0),
    ] = 300.0,
    rate: Annotated[
        float,
        typer.Option("--rate", help="Maximum requests per second.", min=0.1, max=50.0),
    ] = 5.0,
    auth_header: Annotated[
        list[str] | None,
        typer.Option(
            "--auth-header",
            help="Header of a logged-in session, such as 'Cookie: session=...'. Use @FILE to "
            "read it from a file. Can be repeated.",
            metavar="HEADER",
            show_default=False,
        ),
    ] = None,
    exclude: Annotated[
        list[str] | None,
        typer.Option(
            "--exclude",
            help="Path that must not be requested, such as /admin or '/reports/*'. "
            "Can be repeated.",
            metavar="PATH",
            show_default=False,
        ),
    ] = None,
    render: Annotated[
        bool,
        typer.Option(
            "--render/--no-render",
            help="Run the scripts of each page in a headless browser, for sites built with "
            "JavaScript. Needs Playwright.",
        ),
    ] = False,
    lab_mode: Annotated[
        bool,
        typer.Option(
            "--lab-mode",
            help="Allow loopback and private network targets, for local test environments.",
        ),
    ] = False,
    insecure: Annotated[
        bool,
        typer.Option(
            "--insecure",
            help="Skip TLS certificate verification. Requires --lab-mode.",
        ),
    ] = False,
    verbose: Annotated[
        bool,
        typer.Option(
            "--verbose/--no-verbose", "-v", help="Show scan settings and progress details."
        ),
    ] = False,
    yes: Annotated[
        bool,
        typer.Option("--yes", "-y", help="Skip the authorization confirmation prompt."),
    ] = False,
) -> None:
    """Run a security scan against an authorized target URL."""
    _configure_logging(verbose)

    # Everything that can be rejected is checked before the scan starts, so that
    # a typo in --output does not cost the user a finished scan.
    if (
        output
        and output.suffix.lower() in _FORMAT_BY_SUFFIX
        and _is_from_command_line(context, "output")
        and not _is_from_command_line(context, "output_format")
    ):
        output_format = None  # The extension wins over a format in a settings file.
    if output_format is None:
        suffix = output.suffix.lower() if output else ""
        output_format = _FORMAT_BY_SUFFIX.get(suffix, OutputFormat.text)
    if output and (output.is_dir() or not output.parent.is_dir()):
        _fail(f"Cannot write a report to {output}: not a file in an existing directory.")

    if render and not browser.is_available():
        _fail(f"--render needs Playwright. {browser.INSTALL_HINT}")

    try:
        config = ScanConfig(
            target=ScopeValidator(lab_mode=lab_mode).validate_target_url(target),
            exclude=tuple(exclude or ()),
            auth_headers=parse_auth_headers(auth_header or ()),
            profile=profile,
            output_format=output_format,
            output_file=str(output) if output else None,
            max_depth=depth,
            timeout=timeout,
            max_pages=max_pages,
            max_requests=max_requests or _default_max_requests(max_pages, render),
            max_scan_duration=max_duration,
            requests_per_second=rate,
            render=render,
            lab_mode=lab_mode,
            verify_tls=not insecure,
            verbose=verbose,
        )
    except ScopeError as exc:
        _fail(f"Target rejected: {exc}")
    except ValidationError as exc:
        _fail("; ".join(error["msg"] for error in exc.errors()))
    except OSError as exc:
        _fail(f"Cannot read the login headers: {exc}")
    except ValueError as exc:
        _fail(str(exc))

    baseline = None
    if baseline_file:
        if output and output.resolve() == baseline_file.resolve():
            # The next scan would then accept everything that this one reports as new.
            _fail("--output would replace the baseline. Write the report to another file.")
        try:
            baseline = Baseline.load(baseline_file, config.target)
        except OSError as exc:
            _fail(f"Cannot read the baseline: {exc}")
        except ValueError as exc:
            _fail(str(exc))

    if not yes:
        _confirm_authorization()

    shown_target = redact_text(redact_url_query_params(config.target))
    err_console.print(f"[bold green]Starting scan:[/bold green] {escape(shown_target)}")
    if verbose:
        _print_settings(config)
    if profile == ScanProfile.active:
        err_console.print(
            "[yellow]No active checks are implemented yet. Running the passive checks.[/yellow]"
        )
    if config.auth_headers:
        names = ", ".join(config.auth_headers)
        err_console.print(f"[yellow]Scanning with a login ({escape(names)}).[/yellow]")
        if config.target.startswith("http://"):
            err_console.print("[red]The login is sent unencrypted to this http:// target.[/red]")
    if lab_mode:
        err_console.print("[yellow]Lab mode: private network targets are allowed.[/yellow]")

    with Progress(
        SpinnerColumn(),
        TextColumn("{task.description}"),
        console=err_console,
        transient=True,
    ) as progress:
        progress.add_task("Scanning… (Ctrl+C to stop and keep partial results)", total=None)
        result = ScanOrchestrator(config).run()
    if baseline:
        result = baseline.compare(result)

    _write_report(result, output_format, output)
    raise typer.Exit(code=_exit_code(result))


def _default_max_requests(max_pages: int, render: bool) -> int:
    """Allow for redirects and, when rendering, for the data that pages load."""
    if render:
        return min(2000, max(500, 10 * max_pages))
    return max(200, 2 * max_pages)


def _fail(message: str) -> NoReturn:
    """Print an error and exit before any scanning has happened."""
    err_console.print(f"[red]Error:[/red] {escape(message)}", soft_wrap=True)
    raise typer.Exit(code=ExitCode.invalid_input)


def _redact_log_record(record: logging.LogRecord) -> bool:
    """Remove secrets from a log message, whatever it quotes."""
    record.msg, record.args = redact_text(record.getMessage()), None
    if record.exc_info:
        record.exc_text = redact_text(logging.Formatter().formatException(record.exc_info))
        record.exc_info = None
    return True


def _configure_logging(verbose: bool) -> None:
    """
    Show the scanner's own log messages in verbose mode only.

    Problems worth knowing about are part of the report either way.
    """
    package_logger = logging.getLogger("zelythion")
    handler = RichHandler(console=err_console, show_path=False)
    handler.addFilter(_redact_log_record)
    package_logger.handlers = [handler]
    package_logger.setLevel(logging.INFO if verbose else logging.CRITICAL)
    package_logger.propagate = False


def _confirm_authorization() -> None:
    err_console.print(
        Panel(
            Text(AUTHORIZATION_NOTICE, style="yellow"),
            title="[bold red]⚠ Authorization Required[/bold red]",
            border_style="red",
        )
    )
    try:
        confirmed = typer.confirm(
            "Do you confirm you are authorized to scan this target?", err=True
        )
    except typer.Abort:
        # No answer is available, typically because stdin is not a terminal.
        err_console.print()
        confirmed = False
    if not confirmed:
        _fail("Scan cancelled: authorization not confirmed. Use --yes in scripts.")


def _print_settings(config: ScanConfig) -> None:
    settings = {
        "Profile": config.profile.value,
        "Checks": len(ALL_CHECKS),
        "Timeout": f"{config.timeout:g}s",
        "Max pages": config.max_pages,
        "Max depth": config.max_depth,
        "Max requests": config.max_requests,
        "Max duration": f"{config.max_scan_duration:g}s",
        "Rate limit": f"{config.requests_per_second:g} requests/s",
        "Verify TLS": "yes" if config.verify_tls else "no",
    }
    for label, value in settings.items():
        err_console.print(f"[dim]{label:<12}: {value}[/dim]")


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------


def _write_report(result: ScanResult, output_format: OutputFormat, output: Path | None) -> None:
    """Write the report to a file or stdout. With a file, also print a summary."""
    if output is None:
        if output_format == OutputFormat.text:
            _print_summary(result, console)
        else:
            # Not through Rich, which would wrap lines and interpret markup. As bytes,
            # because reports are UTF-8 whatever the encoding of the terminal.
            typer.echo(_render(result, output_format).encode("utf-8"))
        return

    try:
        if output_format == OutputFormat.text:
            with output.open("w", encoding="utf-8") as file:
                _print_summary(result, Console(file=file))
        else:
            output.write_text(_render(result, output_format), encoding="utf-8")
    except OSError as exc:
        _print_summary(result, console)
        err_console.print(f"[red]Error:[/red] Could not write the report: {escape(str(exc))}")
        raise typer.Exit(code=ExitCode.scan_incomplete) from None

    _print_summary(result, console)
    err_console.print(f"[green]Report written to:[/green] {escape(str(output))}")


def _render(result: ScanResult, output_format: OutputFormat) -> str:
    if output_format == OutputFormat.html:
        return generate_html_report(result)
    if output_format == OutputFormat.sarif:
        return generate_sarif_report(result)
    return generate_json_report(result)


def _print_summary(result: ScanResult, out: Console) -> None:
    """Print a human-readable scan summary."""
    stats = result.stats
    out.print(
        f"[bold]Scan {result.status.value.replace('_', ' ')}[/bold] "
        f"after {stats.duration_seconds:.1f}s: "
        f"{stats.total_requests} request(s), {stats.pages_discovered} page(s), "
        f"{stats.checks_executed} check(s) run\n"
    )

    for error in result.errors:
        out.print(f"[yellow]⚠ {escape(error)}[/yellow]", soft_wrap=True)
    if result.errors:
        out.print()

    if result.status == ScanStatus.failed:
        out.print("[red]No page could be retrieved, so nothing was assessed.[/red]")
        return
    if result.status == ScanStatus.login_failed:
        out.print("[yellow]⚠ Results do not cover the pages behind the login.[/yellow]\n")
    elif result.status != ScanStatus.complete:
        out.print("[yellow]⚠ The scan stopped early, so results are incomplete.[/yellow]\n")

    if not result.findings:
        out.print("[green]✓ No findings detected.[/green]")
        out.print("[dim]Note: absence of findings is not proof of security.[/dim]")
        _print_comparison(result, out)
        return

    for finding in result.sorted_findings():
        colour = _SEVERITY_COLOUR[finding.severity]
        out.print(
            f"[{colour}]{finding.severity.value.upper():<8}[/]  "
            f"[bold]{finding.check_id:<7}[/bold]  {escape(finding.title)}"
            f"{'' if result.is_new(finding) else ' [dim](known)[/dim]'}",
            soft_wrap=True,
        )
        more = f" (+{len(finding.additional_urls)} more)" if finding.additional_urls else ""
        out.print(f"{'':19}[dim]{escape(finding.affected_url)}{more}[/dim]", soft_wrap=True)

    counts = "  ".join(
        f"[{_SEVERITY_COLOUR[Severity(severity)]}]{count} {severity}[/]"
        for severity, count in result.summary_counts().items()
        if count
    )
    out.print(f"\nFindings: {counts}")
    _print_comparison(result, out)
    out.print("[dim]Use --format json or --format html for evidence and remediation.[/dim]")


def _print_comparison(result: ScanResult, out: Console) -> None:
    if result.baseline is None:
        return
    new = len(result.baseline.new_urls)
    out.print(
        f"Compared with the baseline: {new} new, {len(result.findings) - new} known, "
        f"{len(result.baseline.resolved)} no longer found, "
        f"{result.baseline.unchecked} on pages that were not checked again"
    )
    for finding in result.baseline.resolved:
        more = f" (+{len(finding.urls) - 1} more)" if len(finding.urls) > 1 else ""
        out.print(
            f"  [green]No longer found:[/green] {escape(finding.check_id)} "
            f"{escape(finding.title)} [dim]{escape(finding.urls[0])}{more}[/dim]",
            soft_wrap=True,
        )


def _exit_code(result: ScanResult) -> ExitCode:
    """
    Return the exit code for a result. Serious findings outrank an incomplete scan.

    With a baseline, only new findings count.
    """
    severities = {finding.severity for finding in result.findings if result.is_new(finding)}
    if Severity.critical in severities:
        return ExitCode.critical_findings
    if Severity.high in severities:
        return ExitCode.high_findings
    if result.status != ScanStatus.complete:
        return ExitCode.scan_incomplete
    return ExitCode.ok


# ---------------------------------------------------------------------------
# zelythion checks list
# ---------------------------------------------------------------------------


@checks_app.command("list")
def checks_list() -> None:
    """List all available security checks."""
    table = Table(title="Available Security Checks", header_style="bold cyan")
    for column in ("ID", "Name", "OWASP", "Mode", "Status"):
        table.add_column(column)

    for check in ALL_CHECKS:
        category = f"{check.owasp.category_id}:{check.owasp.edition}"
        table.add_row(check.check_id, check.name, category, "Passive", "[green]Available[/green]")
    for row in _PLANNED_CHECKS:
        table.add_row(*row, "[yellow]Planned[/yellow]")

    console.print(table)
    console.print(f"\n[dim]{len(ALL_CHECKS)} available  |  {len(_PLANNED_CHECKS)} planned[/dim]")


# ---------------------------------------------------------------------------
# Root --version flag
# ---------------------------------------------------------------------------


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option("--version", callback=_version_callback, is_eager=True, help="Show version."),
    ] = False,
) -> None:
    """Zelythion: an extensible, evidence-driven web application security scanner."""
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            # Findings can contain any character. Escape what the terminal cannot show.
            stream.reconfigure(errors="backslashreplace")


if __name__ == "__main__":
    app()
