"""
Zelythion scan orchestrator.

The orchestrator coordinates the full scan lifecycle:
  1. Validates the target URL and builds the scope.
  2. Creates a bounded HTTP client.
  3. Crawls all reachable pages within scope.
  4. Runs all enabled checks against each page response.
  5. For HTTPS targets, checks how the same host answers over plain HTTP.
  6. Aggregates findings into a ScanResult.

Design decisions:
- An exception inside a check is recorded as a scan error, not a crash.
- The same issue on many pages is reported once, with every affected URL listed.
- Network failures, timeouts, and Ctrl+C all still return a ScanResult holding
  whatever was found up to that point.
"""

from __future__ import annotations

import logging
import time
import urllib.parse
from collections.abc import Sequence
from datetime import UTC, datetime

import httpx

from zelythion import __version__
from zelythion.auth import is_login_url
from zelythion.checks import ALL_CHECKS, BaseCheck
from zelythion.config import ScanConfig, ScanProfile
from zelythion.crawler import CrawlSummary, PassiveCrawler
from zelythion.errors import ScopeError, ZelythionError
from zelythion.http_client import BoundedHttpClient, HttpResponse
from zelythion.models import Finding, ScanResult, ScanStats
from zelythion.scope import ScopeValidator, effective_port

logger = logging.getLogger(__name__)

_LIMITATIONS: tuple[str, ...] = (
    "JavaScript-rendered content is not evaluated.",
    "TLS cipher suites and certificate chain quality are not assessed.",
    "A scan with no findings does not mean the target is secure.",
)

_ANONYMOUS_LIMITATION = "Pages that require authentication are not tested."

_LOGIN_LIMITATION = "Only pages that the supplied login can access were tested."

_ACTIVE_PROFILE_LIMITATION = (
    "No active checks are implemented yet, so the active profile ran the passive checks only."
)


class ScanOrchestrator:
    """
    Coordinates a full multi-page scan run. Use one instance per scan.

    Usage::

        config = ScanConfig(target="https://example.com")
        result = ScanOrchestrator(config).run()

    Args:
        config: Validated scan configuration.
        checks: Checks to run, or None for all of them.
        transport: Replaces the network layer, for testing.
    """

    def __init__(
        self,
        config: ScanConfig,
        checks: Sequence[BaseCheck] | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._config = config
        self._checks = ALL_CHECKS if checks is None else checks
        self._transport = transport

        self._findings = _FindingCollector()
        self._errors: list[str] = []
        self._checks_executed = 0
        self._checks_failed = 0
        self._timed_out = False
        self._cancelled = False
        self._login_prompts = 0
        self._login_failed = False

    def run(self) -> ScanResult:
        """
        Execute the scan and return a complete ScanResult.

        Target and network problems never raise; they are reported through
        ScanResult.errors and ScanResult.status.
        """
        started_at = datetime.now(tz=UTC)
        started = time.monotonic()
        summary = CrawlSummary()
        request_count = 0
        authenticated = bool(self._config.auth_headers)

        def out_of_time() -> bool:
            self._timed_out = time.monotonic() - started > self._config.max_scan_duration
            return self._timed_out

        try:
            validator = ScopeValidator(lab_mode=self._config.lab_mode)
            target = validator.validate_target_url(self._config.target)
            scope = validator.build_scope_from_target(
                target,
                excluded_paths=self._config.exclude,
                # A link that logs out or deletes something does nothing without a login.
                avoid_state_changes=authenticated,
            )
            validator.validate_url_in_scope(target, scope)
        except ScopeError as exc:
            target = self._config.target
            self._errors.append(f"Target validation failed: {exc}")
        else:
            with BoundedHttpClient(self._config, scope, self._transport) as client:
                crawler = PassiveCrawler(
                    config=self._config,
                    scope=scope,
                    client=client,
                    on_error=lambda url, exc: self._errors.append(str(exc)),
                    should_stop=out_of_time,
                )
                pages = crawler.crawl(start_url=target)
                summary = pages.summary
                try:
                    for page in pages:
                        if authenticated and _asks_for_login(page.response):
                            self._login_prompts += 1
                            self._login_failed = self._login_failed or page.depth == 0
                        self._run_checks(page.response, self._checks)
                        if out_of_time():
                            break
                    if not self._timed_out:
                        self._check_login(client, target)
                        self._probe_plain_http(client, target)
                except KeyboardInterrupt:
                    self._cancelled = True
                request_count = client.request_count

        return ScanResult(
            scanner_version=__version__,
            target=target,
            scan_profile=self._config.profile.value,
            authenticated=authenticated,
            started_at=started_at,
            completed_at=datetime.now(tz=UTC),
            timed_out=self._timed_out,
            cancelled=self._cancelled,
            login_failed=self._login_failed,
            findings=self._findings.results(),
            errors=self._errors,
            coverage_limitations=self._limitations(summary),
            stats=ScanStats(
                total_requests=request_count,
                pages_discovered=summary.pages_crawled,
                checks_executed=self._checks_executed,
                checks_skipped=self._checks_failed,
                duration_seconds=time.monotonic() - started,
                errors=len(self._errors),
            ),
        )

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    def _run_checks(self, response: HttpResponse, checks: Sequence[BaseCheck]) -> None:
        for check in checks:
            try:
                findings = check.run(response)
            except Exception as exc:
                self._checks_failed += 1
                self._errors.append(f"Check {check.check_id} failed on {response.url}: {exc}")
                logger.exception("Check %s failed", check.check_id)
                continue
            self._checks_executed += 1
            for finding in findings:
                self._findings.add(finding)

    def _check_login(self, client: BoundedHttpClient, target: str) -> None:
        """
        Report pages that asked for a login although credentials were supplied.

        Some pages may simply be off limits for the account. If the start page now
        asks for a login as well, the session has ended.
        """
        if not self._login_prompts:
            return
        if not self._login_failed:
            try:
                self._login_failed = _asks_for_login(client.get(target))
            except ZelythionError as exc:
                logger.debug("Could not check whether the session is still valid: %s", exc)
        self._errors.append(
            "The target did not accept the supplied login, or ended the session during the scan."
            if self._login_failed
            else f"{self._login_prompts} page(s) asked for a login. The supplied login may not "
            "have access to them."
        )

    def _probe_plain_http(self, client: BoundedHttpClient, target: str) -> None:
        """
        Check whether an HTTPS site also serves content over plain HTTP.

        A crawl that starts on https:// never sees this, although it is what
        visitors who type the bare hostname may get.
        """
        parsed = urllib.parse.urlparse(target)
        if parsed.scheme != "https" or effective_port(parsed) != 443:
            return
        checks = [check for check in self._checks if check.runs_on_http_probe]
        if not checks:
            return
        try:
            response = client.get(f"http://{parsed.netloc}/", follow_redirects=False)
        except ZelythionError as exc:
            # Nothing listening on port 80 is a perfectly good configuration.
            logger.debug("Plain HTTP probe got no answer: %s", exc)
            return
        self._run_checks(response, checks)

    def _limitations(self, summary: CrawlSummary) -> list[str]:
        authenticated = bool(self._config.auth_headers)
        limitations = [_LOGIN_LIMITATION if authenticated else _ANONYMOUS_LIMITATION, *_LIMITATIONS]
        if summary.urls_excluded:
            reason = "are excluded by the configuration"
            if authenticated:
                reason += ", or could end the session or change data"
            limitations.append(
                f"{summary.urls_excluded} link(s) were not followed because they {reason}."
            )
        if self._config.profile == ScanProfile.active:
            limitations.append(_ACTIVE_PROFILE_LIMITATION)
        if summary.urls_skipped_budget:
            budget = (
                f"max_pages={self._config.max_pages}"
                if summary.pages_crawled >= self._config.max_pages
                else f"max_requests={self._config.max_requests}"
            )
            limitations.append(
                f"The crawl stopped at {budget}; "
                f"{summary.urls_skipped_budget} discovered URL(s) were not scanned."
            )
        return limitations


def _asks_for_login(response: HttpResponse) -> bool:
    """Return True if a page was refused for want of a login, or redirected to one."""
    if response.status_code == 401:
        return True
    return (
        bool(response.redirect_chain)
        and is_login_url(response.url)
        and not is_login_url(response.redirect_chain[0])
    )


class _FindingCollector:
    """
    Merges repeated findings.

    Site-wide problems such as a missing header show up on every page. Findings
    that agree on everything but the URL become one finding listing all URLs.
    """

    def __init__(self) -> None:
        self._groups: dict[tuple[str | None, ...], tuple[Finding, dict[str, None]]] = {}

    def add(self, finding: Finding) -> None:
        key = (
            finding.check_id,
            finding.severity,
            finding.affected_component,
            finding.evidence.observed_value,
        )
        _, urls = self._groups.setdefault(key, (finding, {}))
        urls[finding.affected_url] = None

    def results(self) -> list[Finding]:
        merged = []
        for finding, urls in self._groups.values():
            others = [url for url in urls if url != finding.affected_url]
            merged.append(finding.model_copy(update={"additional_urls": others}))
        return merged
