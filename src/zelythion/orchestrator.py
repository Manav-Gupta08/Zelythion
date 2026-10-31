"""
Zelythion scan orchestrator.

The orchestrator coordinates the full scan lifecycle:
  1. Validates the target URL and builds the scope.
  2. Creates a bounded HTTP client.
  3. Crawls all reachable pages within scope (up to max_pages / max_depth).
  4. Runs all enabled checks against each page response.
  5. Aggregates findings into a ScanResult (deduplicating by check+URL).
  6. Enforces the max_scan_duration deadline.

Design decisions:
- The orchestrator never imports checks directly; it accepts a check registry.
- Each check exception is caught and recorded as a scan error, not a crash.
- Findings are deduplicated by (check_id, affected_url) to prevent the same
  configuration gap from generating hundreds of duplicate findings across
  many pages.
- The scan result is always returned, even on partial failure.
- Crawl statistics are captured from the iterator's summary after the crawl
  loop completes; the client's request_count is the authoritative request total.
"""

from __future__ import annotations

import logging
import time
from datetime import UTC, datetime

from zelythion import __version__
from zelythion.checks.base import BaseCheck
from zelythion.checks.cookies import ALL_COOKIE_CHECKS
from zelythion.checks.disclosure import ALL_DISCLOSURE_CHECKS
from zelythion.checks.headers import ALL_HEADER_CHECKS
from zelythion.checks.tls import ALL_TLS_CHECKS
from zelythion.config import ScanConfig
from zelythion.crawler import CrawlIterator, CrawlSummary, PassiveCrawler
from zelythion.errors import ZelythionError
from zelythion.http_client import BoundedHttpClient
from zelythion.models import Finding, ScanResult, ScanStats
from zelythion.scope import ScopeValidator

logger = logging.getLogger(__name__)

# Default registry — all passive checks enabled.
DEFAULT_CHECKS: list[BaseCheck] = (
    ALL_HEADER_CHECKS + ALL_COOKIE_CHECKS + ALL_TLS_CHECKS + ALL_DISCLOSURE_CHECKS
)


class ScanOrchestrator:
    """
    Coordinates a full multi-page scan run.

    Usage::

        config = ScanConfig(target="https://example.com")
        orchestrator = ScanOrchestrator(config)
        result = orchestrator.run()
    """

    def __init__(
        self,
        config: ScanConfig,
        checks: list[BaseCheck] | None = None,
    ) -> None:
        self._config = config
        self._checks = checks if checks is not None else DEFAULT_CHECKS
        self._validator = ScopeValidator()

    def run(self) -> ScanResult:
        """
        Execute the scan and return a complete ScanResult.

        Never raises — all errors are captured in ScanResult.errors.
        """
        started_at = datetime.now(tz=UTC)
        deadline = time.monotonic() + self._config.max_scan_duration
        errors: list[str] = []
        limitations: list[str] = [
            "JavaScript-rendered content is not evaluated.",
            "Authenticated endpoints are not tested without credentials.",
            "A scan with no findings does not mean the target is secure.",
            "TLS certificate details are observed but not deeply validated "
            "without a live connection.",
        ]

        # --- Scope setup ---
        try:
            target = self._validator.validate_target_url(self._config.target)
            scope = self._validator.build_scope_from_target(target)
        except ZelythionError as exc:
            return ScanResult(
                scanner_version=__version__,
                target=self._config.target,
                scan_profile=self._config.profile.value,
                started_at=started_at,
                completed_at=datetime.now(tz=UTC),
                errors=[f"Target validation failed: {exc}"],
                coverage_limitations=limitations,
                stats=ScanStats(),
            )

        all_findings: list[Finding] = []
        checks_executed = 0
        checks_skipped = 0
        timed_out = False

        def on_crawl_error(url: str, exc: Exception) -> None:
            errors.append(f"Crawl error on {url!r}: {exc}")

        # Deduplication key: (check_id, normalized_affected_url)
        seen_findings: set[tuple[str, str]] = set()

        # Capture the iterator so we can read its summary after the loop.
        crawl_iterator: CrawlIterator | None = None

        with BoundedHttpClient(config=self._config, scope=scope) as client:
            crawler = PassiveCrawler(
                config=self._config,
                scope=scope,
                client=client,
                on_error=on_crawl_error,
            )

            crawl_iterator = crawler.crawl(start_url=target)

            for page in crawl_iterator:
                # Deadline guard.
                if time.monotonic() > deadline:
                    timed_out = True
                    errors.append(
                        f"Scan deadline reached after "
                        f"{crawl_iterator.summary.pages_crawled} page(s); "
                        "crawl terminated early."
                    )
                    break

                logger.info(
                    "Running %d checks on %s (depth=%d)",
                    len(self._checks),
                    page.url,
                    page.depth,
                )

                for check in self._checks:
                    if time.monotonic() > deadline:
                        timed_out = True
                        break
                    try:
                        page_findings = check.run(page.response)
                        checks_executed += 1
                        for f in page_findings:
                            dedup_key = (f.check_id, f.affected_url)
                            if dedup_key not in seen_findings:
                                seen_findings.add(dedup_key)
                                all_findings.append(f)
                    except Exception as exc:
                        checks_skipped += 1
                        err_msg = f"Check {check.check_id} raised on {page.url!r}: {exc}"
                        errors.append(err_msg)
                        logger.exception(err_msg)

            # Capture crawl stats from the iterator after the loop.
            crawl_summary: CrawlSummary = (
                crawl_iterator.summary if crawl_iterator is not None else CrawlSummary()
            )
            total_requests = client.request_count

        completed_at = datetime.now(tz=UTC)
        duration = (completed_at - started_at).total_seconds()

        return ScanResult(
            scanner_version=__version__,
            target=target,
            scan_profile=self._config.profile.value,
            started_at=started_at,
            completed_at=completed_at,
            timed_out=timed_out,
            findings=all_findings,
            errors=errors,
            coverage_limitations=limitations,
            stats=ScanStats(
                total_requests=total_requests,
                pages_discovered=crawl_summary.pages_crawled,
                checks_executed=checks_executed,
                checks_skipped=checks_skipped,
                duration_seconds=duration,
                errors=len(errors),
            ),
        )

    def _timeout_result(
        self,
        started_at: datetime,
        errors: list[str],
        limitations: list[str],
    ) -> ScanResult:
        errors.append(
            f"Scan exceeded max_scan_duration ({self._config.max_scan_duration}s) "
            "and was terminated."
        )
        return ScanResult(
            scanner_version=__version__,
            target=self._config.target,
            scan_profile=self._config.profile.value,
            started_at=started_at,
            completed_at=datetime.now(tz=UTC),
            timed_out=True,
            errors=errors,
            coverage_limitations=limitations,
            stats=ScanStats(),
        )
