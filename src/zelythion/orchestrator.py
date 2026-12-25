"""
Zelythion scan orchestrator.

The orchestrator coordinates the full scan lifecycle:
  1. Validates the target URL and builds the scope.
  2. Creates a bounded HTTP client.
  3. Crawls all reachable pages within scope.
  4. Runs all enabled checks against each page response.
  5. For HTTPS targets, checks how the same host answers over plain HTTP.
  6. Loads the script files of the site for the checks that search them.
  7. Aggregates findings into a ScanResult.

Design decisions:
- An exception inside a check is recorded as a scan error, not a crash.
- The same issue on many pages is reported once, with every affected URL listed.
- Network failures, timeouts, and Ctrl+C all still return a ScanResult holding
  whatever was found up to that point.
"""

from __future__ import annotations

import contextlib
import logging
import time
import urllib.parse
from collections.abc import Callable, Sequence
from datetime import UTC, datetime

import httpx

from zelythion import __version__
from zelythion.auth import is_login_url
from zelythion.browser import BrowserRenderer
from zelythion.checks import ALL_CHECKS, BaseCheck
from zelythion.checks.secrets import SCRIPT_SEARCH_WINDOW
from zelythion.config import ScanConfig, ScanProfile
from zelythion.crawler import CrawlIterator, CrawlSummary, PassiveCrawler
from zelythion.errors import RenderError, ScopeError, ZelythionError
from zelythion.http_client import BoundedHttpClient, HttpResponse
from zelythion.models import Finding, ScanResult, ScanStats
from zelythion.scope import ScopeValidator, effective_port
from zelythion.scripts import ScriptLoader
from zelythion.utils import redact_url_query_params

logger = logging.getLogger(__name__)

_LIMITATIONS: tuple[str, ...] = (
    "TLS cipher suites and certificate chain quality are not assessed.",
    "A scan with no findings does not mean the target is secure.",
)

_STATIC_LIMITATION = "JavaScript-rendered content is not evaluated."

_RENDERED_LIMITATION = "Content that appears only after clicking or typing is not evaluated."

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
        self._checked_urls: dict[str, None] = {}
        self._searched_scripts: dict[str, None] = {}
        self._scripts: ScriptLoader | None = None
        self._cut_scripts: set[str] = set()  # Too large to be searched to their end.
        self._failed_urls: set[str] = set()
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
        renderer: BrowserRenderer | None = None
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
                if any(check.runs_on_scripts for check in self._checks):
                    self._scripts = ScriptLoader(client, scope, validator)
                try:
                    with self._open_renderer(client, out_of_time) as renderer:
                        crawler = PassiveCrawler(
                            config=self._config,
                            scope=scope,
                            client=client,
                            on_error=self._page_failed,
                            render=renderer.render if renderer else None,
                            should_stop=out_of_time,
                        )
                        pages = crawler.crawl(start_url=target)
                        summary = pages.summary
                        self._scan_pages(pages, client, renderer, target, out_of_time)
                except RenderError as exc:
                    self._errors.append(str(exc))
                except KeyboardInterrupt:
                    self._cancelled = True
                request_count = client.request_count

        return ScanResult(
            scanner_version=__version__,
            target=target,
            scan_profile=self._config.profile.value,
            authenticated=authenticated,
            rendered=self._config.render,
            started_at=started_at,
            completed_at=datetime.now(tz=UTC),
            timed_out=self._timed_out,
            cancelled=self._cancelled,
            login_failed=self._login_failed,
            findings=self._findings.results(),
            errors=self._errors,
            coverage_limitations=self._limitations(summary, renderer),
            checked_urls=[url for url in self._checked_urls if url not in self._failed_urls],
            searched_scripts=self._completely_searched_scripts(),
            urls_not_visited=summary.urls_skipped_budget
            + (self._scripts.remaining_count if self._scripts else 0),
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

    def _open_renderer(
        self, client: BoundedHttpClient, should_stop: Callable[[], bool]
    ) -> contextlib.AbstractContextManager[BrowserRenderer | None]:
        if self._config.render:
            return BrowserRenderer(self._config, client, should_stop)
        return contextlib.nullcontext()

    def _scan_pages(
        self,
        pages: CrawlIterator,
        client: BoundedHttpClient,
        renderer: BrowserRenderer | None,
        target: str,
        out_of_time: Callable[[], bool],
    ) -> None:
        """Run the checks on every page, then the checks of the site as a whole."""
        try:
            for page in pages:
                if self._scripts:
                    self._scripts.add_page(page.response)
                if self._needs_login(page.response):
                    self._login_prompts += 1
                    self._login_failed = self._login_failed or page.depth == 0
                self._run_checks(page.response, self._checks)
                self._mark_checked(page.response)
                if page.response.is_script:
                    self._record_script(page.response)
                if out_of_time():
                    break
        finally:
            if self._scripts and renderer:
                self._scripts.add(renderer.script_urls)
        if not self._timed_out:
            self._check_login(client, renderer, target, self._login_prompts, "page(s)")
            self._probe_plain_http(client, target)
            self._search_scripts(client, renderer, target, out_of_time)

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

    def _check_login(
        self,
        client: BoundedHttpClient,
        renderer: BrowserRenderer | None,
        target: str,
        prompts: int,
        kind: str,
    ) -> None:
        """
        Report pages or script files that asked for a login although credentials were supplied.

        Some pages may simply be off limits for the account. If the start page now
        asks for a login as well, the session has ended.
        """
        if not prompts:
            return
        if not self._login_failed:
            try:
                response = client.get(target)
                if renderer:
                    errors = renderer.render([response])
                    self._errors.extend(str(error) for error in errors.values())
                self._login_failed = _asks_for_login(response)
            except ZelythionError as exc:
                logger.debug("Could not check whether the session is still valid: %s", exc)
        self._errors.append(
            "The target did not accept the supplied login, or ended the session during the scan."
            if self._login_failed
            else f"{prompts} {kind} asked for a login. The supplied login may not "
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
        self._mark_checked(response)

    def _search_scripts(
        self,
        client: BoundedHttpClient,
        renderer: BrowserRenderer | None,
        target: str,
        out_of_time: Callable[[], bool],
    ) -> None:
        """Run the checks for scripts on the site's own script files."""
        if not self._scripts:
            return
        loaded = renderer.take_scripts() if renderer else {}
        checks = [check for check in self._checks if check.runs_on_scripts]
        login_prompts = 0
        for script in self._scripts.load(out_of_time, loaded):
            script.is_script = True
            self._run_checks(script, checks)
            self._record_script(script)
            login_prompts += self._needs_login(script)
        if not self._login_failed:
            self._check_login(client, renderer, target, login_prompts, "script file(s)")

    def _record_script(self, script: HttpResponse) -> None:
        """Remember whether the search of a script file could have found its secrets."""
        urls = [*script.redirect_chain, script.url]
        if self._scripts and (self._needs_login(script) or not _shows_problems(script)):
            self._scripts.failed.add(urls[0])
        elif len(script.text) > SCRIPT_SEARCH_WINDOW:
            self._cut_scripts.add(urls[0])
        else:
            self._searched_scripts.update(dict.fromkeys(urls))

    def _needs_login(self, response: HttpResponse) -> bool:
        return bool(self._config.auth_headers) and _asks_for_login(response)

    def _completely_searched_scripts(self) -> list[str]:
        """
        Return the URLs of scripts whose secrets, if they had any, were found.

        Reports redact URLs. Those that look the same as one that was not searched are
        left out, because a comparison could not tell them apart.
        """
        if not self._scripts:
            return []
        missed = {*self._scripts.remaining, *self._scripts.failed, *self._cut_scripts}
        redacted = {redact_url_query_params(url) for url in missed}
        return [
            url for url in self._searched_scripts if redact_url_query_params(url) not in redacted
        ]

    def _page_failed(self, url: str, error: ZelythionError) -> None:
        self._failed_urls.add(url)
        if self._scripts:
            self._scripts.add_failed_page(url)
        self._errors.append(str(error))

    def _mark_checked(self, response: HttpResponse) -> None:
        """Record the URLs whose problems would have come up in this scan."""
        if _shows_problems(response):
            self._checked_urls.update(dict.fromkeys([*response.redirect_chain, response.url]))

    def _limitations(self, summary: CrawlSummary, renderer: BrowserRenderer | None) -> list[str]:
        authenticated = bool(self._config.auth_headers)
        limitations = [
            _RENDERED_LIMITATION if self._config.render else _STATIC_LIMITATION,
            _LOGIN_LIMITATION if authenticated else _ANONYMOUS_LIMITATION,
            *_LIMITATIONS,
        ]
        if renderer and renderer.unfinished_pages:
            limitations.append(
                f"{renderer.unfinished_pages} page(s) were still loading when their time was up, "
                "so content that scripts add may be missing. A higher timeout gives them more time."
            )
        if renderer and renderer.blocked_requests:
            limitations.append(
                f"{renderer.blocked_requests} request(s) made by scripts were blocked or failed, "
                "so pages that depend on them may be incomplete. Only GET requests to the target "
                "are sent."
            )
        if summary.urls_excluded:
            reason = "are excluded by the configuration"
            if authenticated:
                reason += ", or could end the session or change data"
            limitations.append(
                f"{summary.urls_excluded} link(s) were not followed because they {reason}."
            )
        if self._scripts:
            limitations.extend(_script_limitations(self._scripts, len(self._cut_scripts)))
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


def _script_limitations(scripts: ScriptLoader, cut: int) -> list[str]:
    reasons = (
        (scripts.remaining_count, "because the scan reached a limit or was stopped"),
        (len(scripts.failed), "because they could not be loaded"),
        (len(scripts.excluded), "because they are excluded from the scan"),
        (
            len(scripts.outside_scope),
            "because they are outside the scan scope, such as on other hosts",
        ),
    )
    limitations = [
        f"{count} script file(s) were not searched for secrets, {reason}."
        for count, reason in reasons
        if count
    ]
    if cut:
        limitations.append(
            f"{cut} script file(s) were too large to be searched for secrets to their end."
        )
    return limitations


def _shows_problems(response: HttpResponse) -> bool:
    """
    Return True if the problems of a URL, if it had any, would be in this response.

    A page that is gone has no problems. One that answers with an error, or that is
    refused, may still have them.
    """
    return response.status_code < 400 or response.status_code in (404, 410)


def _asks_for_login(response: HttpResponse) -> bool:
    """Return True if a page was refused for want of a login, or led to one."""
    if response.status_code == 401:
        return True
    if is_login_url((response.redirect_chain or [response.url])[0]):
        return False  # The login page itself was requested.
    # A login page can have scripts that lead elsewhere, so both URLs count.
    return is_login_url(response.url) or is_login_url(response.rendered_url or "")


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
