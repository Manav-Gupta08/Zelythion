"""
Zelythion passive same-origin crawler.

Performs bounded, breadth-first crawling of HTML pages within the authorized
scan scope. The crawler is entirely passive:

- It only follows links it discovers in HTML responses.
- It never submits forms or sends POST requests.
- It runs the scripts of pages only if it is given a renderer, see browser.py.
- It never follows links outside the authorized scope.
- It enforces the depth, page, and request limits from ScanConfig.

Design decisions:
- URLs are validated and deduplicated before they are queued, so the queue only
  ever holds URLs worth fetching and its size is bounded by max_requests.
- Pages are fetched in batches of up to max_concurrency and yielded in queue
  order, so results are the same as for a sequential crawl.
- Query parameters are preserved: different query strings may yield different
  responses and different header configurations.
- Non-HTML responses are fetched for header and cookie checks, but not parsed.
- robots.txt is not used to authorise or de-authorise scanning. Scope and
  authorization come from the operator, not the target.
"""

from __future__ import annotations

import logging
import threading
import urllib.parse
from collections import deque
from collections.abc import Callable, Iterator, Mapping, Sequence
from concurrent.futures import Future
from dataclasses import dataclass

from zelythion.config import ScanConfig
from zelythion.errors import (
    ExcludedUrlError,
    RedirectOutOfScopeError,
    RequestBudgetExceededError,
    ScopeError,
    ZelythionError,
)
from zelythion.http_client import BoundedHttpClient, HttpResponse
from zelythion.page import HtmlPage
from zelythion.scope import ScopeSpec, ScopeValidator, normalize_url
from zelythion.utils import display_url

logger = logging.getLogger(__name__)

# URLs remembered for deduplication. Far above any request budget, this only
# limits memory use on sites that generate endless links.
_MAX_TRACKED_URLS = 20_000

# Runs the scripts of pages and adds what they produce to them. Returns the errors of
# pages that failed, by URL.
RenderCallback = Callable[[Sequence[HttpResponse]], Mapping[str, ZelythionError]]

ErrorCallback = Callable[[str, ZelythionError], None]

# Static hosts often answer unknown paths with the start page of an app and status 404.
_RENDERED_STATUSES = frozenset({200, 404})


# ---------------------------------------------------------------------------
# URL helpers
# ---------------------------------------------------------------------------


def extract_links(page: HtmlPage, page_url: str) -> list[str]:
    """
    Resolve a page's navigable links to unique absolute http(s) URLs.

    Args:
        page: The parsed HTML page.
        page_url: The URL the page was served from, used with any <base href>
            to resolve relative links.
    """
    links: dict[str, None] = {}
    base_url = page.base_url(page_url)
    for href in page.links:
        try:
            url = urllib.parse.urldefrag(urllib.parse.urljoin(base_url, href)).url
        except ValueError as exc:
            logger.debug("Ignoring malformed link %r: %s", href[:200], exc)
            continue
        if url.lower().startswith(("http://", "https://")):
            links[url] = None
    return list(links)


def dedup_key(url: str) -> str:
    """
    Return a key that is equal for URLs that are almost certainly the same page.

    A trailing slash is ignored. Query parameters are not sorted, because their
    order may matter to the server.
    """
    parsed = urllib.parse.urlparse(normalize_url(url))
    return urllib.parse.urlunparse(parsed._replace(path=parsed.path.rstrip("/") or "/"))


def _redirects_set_cookies(response: HttpResponse) -> bool:
    """Return True if a redirect on the way to a page set cookies worth checking."""
    return any(cookie.url != response.url for cookie in response.set_cookies)


# ---------------------------------------------------------------------------
# Crawl results
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CrawlResult:
    """A single fetched page."""

    url: str
    response: HttpResponse
    depth: int


@dataclass
class CrawlSummary:
    """Aggregated statistics, updated while the crawl runs."""

    pages_crawled: int = 0
    urls_skipped_scope: int = 0
    urls_skipped_budget: int = 0
    urls_excluded: int = 0


# ---------------------------------------------------------------------------
# Crawler
# ---------------------------------------------------------------------------


class PassiveCrawler:
    """
    Breadth-first passive same-origin web crawler.

    Usage::

        config = ScanConfig(target="https://example.com", max_depth=2, max_pages=20)
        scope = ScopeValidator().build_scope_from_target(config.target)
        with BoundedHttpClient(config, scope) as client:
            crawler = PassiveCrawler(config=config, scope=scope, client=client)
            for result in crawler.crawl(start_url=config.target):
                run_checks(result.response)
    """

    def __init__(
        self,
        config: ScanConfig,
        scope: ScopeSpec,
        client: BoundedHttpClient,
        on_error: ErrorCallback | None = None,
        render: RenderCallback | None = None,
        should_stop: Callable[[], bool] | None = None,
    ) -> None:
        self._config = config
        self._scope = scope
        self._client = client
        self._on_error = on_error or (lambda url, exc: None)
        self._render = render
        self._should_stop = should_stop or (lambda: False)

    def crawl(self, start_url: str) -> CrawlIterator:
        """Return an iterator that lazily crawls pages starting from start_url."""
        return CrawlIterator(
            start_url=start_url,
            config=self._config,
            scope=self._scope,
            client=self._client,
            on_error=self._on_error,
            render=self._render,
            should_stop=self._should_stop,
        )


class CrawlIterator:
    """
    Lazy breadth-first iterator over the pages of a site.

    Yields a CrawlResult for each successfully fetched page, and stops when a
    budget is reached, no URLs are left, or should_stop returns True. A page that
    was fetched before is yielded again, but not counted, if redirects on the way
    to it set cookies. Iterate from a single thread.
    """

    def __init__(
        self,
        start_url: str,
        config: ScanConfig,
        scope: ScopeSpec,
        client: BoundedHttpClient,
        on_error: ErrorCallback,
        render: RenderCallback | None,
        should_stop: Callable[[], bool],
    ) -> None:
        self._config = config
        self._scope = scope
        self._client = client
        self._validator = ScopeValidator(lab_mode=config.lab_mode)
        self._on_error = on_error
        self._render = render
        self._should_stop = should_stop

        self._queue: deque[tuple[str, int]] = deque()  # (url, depth)
        self._queued = 0  # Number of URLs ever queued.
        self._seen: set[str] = set()  # Keys of every in-scope URL found so far.
        self._excluded: set[str] = set()  # Keys of every URL excluded from the scan.
        self._visited: set[str] = set()  # Keys of every page fetched, after redirects.
        self._out_of_requests = False

        self.summary = CrawlSummary()
        self._enqueue(start_url, depth=0)
        self._results = self._crawl()

    def __iter__(self) -> CrawlIterator:
        return self

    def __next__(self) -> CrawlResult:
        return next(self._results)

    def _crawl(self) -> Iterator[CrawlResult]:
        # Asked before every batch, because failing pages never reach the caller.
        while not self._should_stop() and (batch := self._next_batch()):
            pages: list[tuple[HttpResponse, int, bool]] = []
            for (url, depth), outcome in zip(batch, self._fetch_all(batch), strict=True):
                if isinstance(outcome, ZelythionError):
                    self._handle_failure(url, depth, outcome)
                else:
                    pages.append((outcome, depth, self._mark_visited(outcome)))
            interrupted = False
            try:
                self._render_all([page for page, _, is_new in pages if is_new])
            except KeyboardInterrupt:
                interrupted = True  # The pages themselves have been fetched, so check them.

            for outcome, depth, is_new in pages:
                if is_new:
                    self.summary.pages_crawled += 1
                    self._enqueue_links(outcome, depth)
                    logger.info(
                        "Crawled [%d/%d] depth=%d %s",
                        self.summary.pages_crawled,
                        self._config.max_pages,
                        depth,
                        display_url(outcome.url),
                    )
                elif not _redirects_set_cookies(outcome):
                    continue
                yield CrawlResult(url=outcome.url, response=outcome, depth=depth)
            if interrupted:
                raise KeyboardInterrupt

    def _next_batch(self) -> list[tuple[str, int]]:
        """Take the next URLs to fetch, or none once a budget has been reached."""
        remaining = self._config.max_pages - self.summary.pages_crawled
        if remaining <= 0 or self._out_of_requests:
            self.summary.urls_skipped_budget += len(self._queue)
            self._queue.clear()
            return []

        batch: list[tuple[str, int]] = []
        while self._queue and len(batch) < min(remaining, self._config.max_concurrency):
            url, depth = self._queue.popleft()
            # An earlier redirect may have led to this page already.
            if dedup_key(url) not in self._visited:
                batch.append((url, depth))
        return batch

    def _fetch_all(self, batch: list[tuple[str, int]]) -> list[HttpResponse | ZelythionError]:
        """Fetch a batch concurrently, returning outcomes in the same order."""
        if len(batch) == 1:
            return [self._fetch(batch[0][0])]

        # Python waits for the threads of an executor before it exits, but not for daemon
        # threads: a server that does not answer cannot delay the exit after Ctrl+C.
        outcomes: list[Future[HttpResponse | ZelythionError]] = []
        for url, _ in batch:
            outcome: Future[HttpResponse | ZelythionError] = Future()
            threading.Thread(target=self._fetch_into, args=(outcome, url), daemon=True).start()
            outcomes.append(outcome)
        return [outcome.result() for outcome in outcomes]

    def _fetch_into(self, outcome: Future[HttpResponse | ZelythionError], url: str) -> None:
        try:
            outcome.set_result(self._fetch(url))
        except BaseException as exc:
            outcome.set_exception(exc)  # Raised again where the result is read.

    def _render_all(self, pages: list[HttpResponse]) -> None:
        """Render the HTML pages. Those that fail keep the HTML from the server."""
        pages = [
            page for page in pages if page.status_code in _RENDERED_STATUSES and page.is_html()
        ]
        if self._render is None or not pages:
            return
        for url, error in self._render(pages).items():
            logger.warning("%s", error)
            self._on_error(url, error)

    def _fetch(self, url: str) -> HttpResponse | ZelythionError:
        try:
            return self._client.get(url)
        except ZelythionError as exc:
            return exc

    def _handle_failure(self, url: str, depth: int, exc: ZelythionError) -> None:
        if isinstance(exc, RequestBudgetExceededError):
            self._out_of_requests = True
            self.summary.urls_skipped_budget += 1
        elif isinstance(exc, RedirectOutOfScopeError) and depth > 0:
            # Links that redirect elsewhere are normal. Only the start URL doing
            # so is a problem, because then there is nothing to scan.
            self.summary.urls_skipped_scope += 1
            logger.debug("%s", exc)
        else:
            logger.warning("%s", exc)
            self._on_error(url, exc)

    def _mark_visited(self, response: HttpResponse) -> bool:
        """Record a page as visited. Returns False if it was visited before."""
        key = dedup_key(response.url)
        if key in self._visited:
            return False
        self._visited.add(key)
        return True

    def _enqueue_links(self, response: HttpResponse, depth: int) -> None:
        if depth < self._config.max_depth and response.is_html():
            for link in extract_links(response.page, response.url):
                self._enqueue(link, depth + 1)

    def _enqueue(self, url: str, depth: int) -> None:
        """Queue a URL if it is in scope and has not been seen before."""
        try:
            validated_url = self._validator.validate_url_in_scope(url, self._scope)
        except ExcludedUrlError as exc:
            if len(self._excluded) < _MAX_TRACKED_URLS:
                self._excluded.add(dedup_key(url))
                self.summary.urls_excluded = len(self._excluded)
            logger.debug("%s", exc)
            return
        except ScopeError as exc:
            self.summary.urls_skipped_scope += 1
            logger.debug("Skipping out-of-scope URL: %s", exc)
            return

        key = dedup_key(validated_url)
        if key in self._seen or key in self._visited or len(self._seen) >= _MAX_TRACKED_URLS:
            return
        self._seen.add(key)
        # Every fetch costs at least one request, so more could never be used.
        if self._queued >= self._config.max_requests:
            self.summary.urls_skipped_budget += 1
            return
        self._queued += 1
        self._queue.append((validated_url, depth))
