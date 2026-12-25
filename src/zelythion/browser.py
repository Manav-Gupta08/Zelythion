"""
Zelythion page rendering.

Runs the scripts of a page in a headless browser, to find links and resources
that are not in the HTML that the server sends.

The pages are untrusted, and a browser would normally send whatever requests they
ask for. Two layers keep every request under the scanner's control:

1. Requests are intercepted and answered through BoundedHttpClient, which applies
   the scan scope, address validation, limits, and login handling. Only GET
   requests for scripts and data are passed on.
2. The browser itself has no network access. Its proxy is a local port that
   refuses connections, which also stops what interception does not see, such as
   WebSocket, WebRTC, and preconnect traffic. It cannot resolve hostnames either.

Each page gets a fresh browser context and a time limit. The browser's own sandbox
stays enabled.

Known limit: a script that was redirected runs under the URL that the page asked
for, so a module that was redirected cannot import others by relative URLs.

Playwright is an optional dependency, see INSTALL_HINT.
"""

from __future__ import annotations

import asyncio
import contextlib
import importlib.util
import logging
import socket
import threading
import time
from collections.abc import Callable, Coroutine, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, TypeVar

from zelythion.config import ScanConfig
from zelythion.errors import RenderError
from zelythion.http_client import BoundedHttpClient, HttpResponse
from zelythion.page import parse_html
from zelythion.scope import MAX_URL_LENGTH
from zelythion.utils import display_url, redact_text, truncate

if TYPE_CHECKING:
    from playwright.async_api import Browser, BrowserContext, Page, Playwright, Request, Route

logger = logging.getLogger(__name__)

T = TypeVar("T")

INSTALL_HINT = (
    'Install it with: pip install "playwright>=1.49" && playwright install --only-shell chromium'
)

_START_FAILURE = "The browser did not start"
_NOT_FOUND = "No browser was found"
_SANDBOX_HINT = (
    "The browser cannot start its sandbox on this system. "
    'See "Pages Built with JavaScript" in the README.'
)

# Playwright's own Chromium first, then browsers that are commonly installed.
_BROWSER_CHANNELS: tuple[str | None, ...] = (None, "chrome", "msedge")

# WebRTC would otherwise send UDP packets past the proxy. Chrome reads the second
# flag and Playwright's headless Chromium the first, so both are needed.
_BROWSER_ARGUMENTS = (
    # Lookups do not go through the proxy, and could carry data in the hostname.
    "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
    "--webrtc-ip-handling-policy=disable_non_proxied_udp",
)

# What a page needs to build its content. Images, media, and fonts are not loaded.
_FETCHED_RESOURCE_TYPES = frozenset({"fetch", "script", "xhr"})

# Request headers that decide what a server returns. Others are not passed on.
_FORWARDED_HEADERS = frozenset({"accept", "accept-language", "x-requested-with"})

# Response headers that describe the transfer rather than the content, or that the
# HTTP client has already dealt with.
_DROPPED_HEADERS = frozenset(
    {"connection", "content-encoding", "content-length", "set-cookie", "transfer-encoding"}
)

# A page is finished once it has been idle for this long: no requests, and no
# script that keeps it busy.
_QUIET_SECONDS = 0.5
_POLL_SECONDS = 0.05

_MAX_REQUESTS_PER_PAGE = 100
_MAX_LINKS_PER_PAGE = 5_000
_MAX_SCRIPT_URLS = 20_000
_MAX_CACHED_SCRIPT_BYTES = 50 * 1024 * 1024

# Extra seconds for reading a page once its loading time is up, and for closing it.
_GRACE_SECONDS = 5.0

# Opening an empty page is quick, but not on a busy computer right after the browser started.
_OPEN_SECONDS = 30.0

# The first start after an installation or a reboot can take more than 30 seconds.
_LAUNCH_SECONDS = 60.0
# Limits the startup as a whole. Leaves every browser enough time to fail.
_STARTUP_SECONDS = 200.0

# Playwright's locators also find links inside open shadow roots.
_LINK_SELECTOR = "a[href], area[href], link[rel=canonical], link[rel=next], link[rel=prev]"
_READ_LINKS = "(elements, limit) => elements.slice(0, limit).map(element => element.href)"


def is_available() -> bool:
    """Return True if the optional browser dependency is installed."""
    return importlib.util.find_spec("playwright") is not None


@dataclass
class _PageVisit:
    """State of one page while it is being rendered."""

    response: HttpResponse
    served: bool = False
    request_count: int = 0
    navigations: list[str] = field(default_factory=list)
    pending: int = 0
    closed: bool = False
    unfinished: bool = False
    last_activity: float = field(default_factory=time.monotonic)


class BrowserRenderer:
    """
    Renders pages in a headless browser. Thread-safe, and meant for one scan.

    Playwright objects belong to one thread, so they live on an event loop in a
    thread of their own. That also allows a hard time limit on every page: a script
    in an endless loop blocks its page, but not the scan.

    Usage::

        with BrowserRenderer(config, client) as renderer:
            errors = renderer.render(responses)  # Updates the page of each response

    Args:
        config: Limits to enforce.
        client: Sends the requests that pages make.
        should_stop: Asked while pages load. If it returns True, they are read as
            they are.
    """

    def __init__(
        self,
        config: ScanConfig,
        client: BoundedHttpClient,
        should_stop: Callable[[], bool] | None = None,
    ) -> None:
        self._config = config
        self._client = client
        self._should_stop = should_stop or (lambda: False)
        self._blocked: set[tuple[str, str]] = set()
        self._unfinished: set[str] = set()
        self._scripts: dict[str, asyncio.Task[HttpResponse | None]] = {}
        self._script_urls: dict[str, None] = {}  # Of all scripts, also those not kept.
        self._script_bytes = 0

        # As many as the client sends at once, so that the requests of a page wait here,
        # where they can still be dropped.
        self._slots = asyncio.Semaphore(config.max_concurrency)
        self._loop = asyncio.new_event_loop()
        self._loop.set_exception_handler(_log_loop_error)
        self._thread = threading.Thread(target=self._loop.run_forever, daemon=True)
        self._restart_lock = asyncio.Lock()
        self._playwright: Playwright | None = None
        self._browser: Browser | None = None
        # Bound but never listening, so connections are refused for as long as the
        # renderer exists and no other program can take the port.
        self._dead_end = socket.socket()

    def __enter__(self) -> BrowserRenderer:
        self._dead_end.bind(("127.0.0.1", 0))
        self._thread.start()
        try:
            self._run(self._start(), _STARTUP_SECONDS)
        except BaseException as exc:
            self.close()
            if isinstance(exc, RenderError) or not isinstance(exc, Exception):
                raise
            raise RenderError(f"{_START_FAILURE}: {_first_line(exc)}") from exc
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        """Close the browser. Never raises."""
        if self._loop.is_closed():
            return
        with contextlib.suppress(Exception):
            self._run(self._stop(), 3 * _GRACE_SECONDS)
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join()
        self._loop.close()
        self._dead_end.close()

    @property
    def blocked_requests(self) -> int:
        """Number of distinct requests that pages wanted to make but were not sent."""
        return len(self._blocked)

    @property
    def unfinished_pages(self) -> int:
        """Number of pages that were still loading when their time was up."""
        return len(self._unfinished)

    @property
    def script_urls(self) -> list[str]:
        """URLs of the scripts that pages asked for."""
        return list(self._script_urls)

    def take_scripts(self) -> dict[str, HttpResponse]:
        """
        Return the scripts that are in memory, by the URL that pages asked for.

        They are not kept, so pages that are rendered later request them again. Waits for
        those that were still loading when the time of their page was up.
        """

        async def collect() -> dict[str, HttpResponse]:
            while not all(task.done() for task in self._scripts.values()):
                if self._should_stop():
                    break
                await asyncio.sleep(_POLL_SECONDS)
            finished = {
                url: task.result()
                for url, task in self._scripts.items()
                if task.done() and not task.cancelled() and task.exception() is None
            }
            self._scripts.clear()
            self._script_bytes = 0
            return {url: script for url, script in finished.items() if script is not None}

        return self._run(collect())

    def render(self, responses: Sequence[HttpResponse]) -> dict[str, RenderError]:
        """
        Run the scripts of pages concurrently and add what they produce to the pages.

        Returns:
            The errors of pages that could not be rendered, by URL. Those pages are
            left as they were.
        """
        return self._run(self._render_all(responses))

    # ------------------------------------------------------------------
    # Event loop
    # ------------------------------------------------------------------

    def _run(self, coroutine: Coroutine[Any, Any, T], timeout: float | None = None) -> T:
        """Run a coroutine on the browser thread and wait for its result."""
        future = asyncio.run_coroutine_threadsafe(coroutine, self._loop)
        try:
            return future.result(timeout)
        except BaseException:
            future.cancel()
            raise

    async def _start(self) -> None:
        try:
            from playwright.async_api import async_playwright
        except ImportError as exc:
            raise RenderError(f"Rendering needs Playwright. {INSTALL_HINT}") from exc
        self._playwright = await async_playwright().start()
        self._browser = await self._launch(self._playwright)

    async def _launch(self, playwright: Playwright) -> Browser:
        port = self._dead_end.getsockname()[1]
        problems = []
        for channel in _BROWSER_CHANNELS:
            try:
                return await playwright.chromium.launch(
                    channel=channel,
                    chromium_sandbox=True,
                    # Browsers reach local addresses without the proxy unless told otherwise.
                    proxy={"server": f"http://127.0.0.1:{port}", "bypass": "<-loopback>"},
                    args=list(_BROWSER_ARGUMENTS),
                    timeout=_LAUNCH_SECONDS * 1000,
                    handle_sigint=False,  # Ctrl+C stops the scan, which closes the browser.
                )
            except Exception as exc:
                problems.append(exc)
        if any(_is_sandbox_problem(problem) for problem in problems):
            raise RenderError(_SANDBOX_HINT)
        for problem in problems:
            if not _is_missing(problem):
                raise RenderError(f"{_START_FAILURE}: {_first_line(problem)}")
        raise RenderError(f"{_NOT_FOUND}. {INSTALL_HINT}")

    async def _stop(self) -> None:
        if self._browser is not None:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(self._browser.close(), _GRACE_SECONDS)
        if self._playwright is not None:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(self._playwright.stop(), _GRACE_SECONDS)
        # Requests of pages that were closed early may still be waiting for an answer.
        tasks = asyncio.all_tasks() - {asyncio.current_task()}
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    # ------------------------------------------------------------------
    # Rendering
    # ------------------------------------------------------------------

    async def _render_all(self, responses: Sequence[HttpResponse]) -> dict[str, RenderError]:
        errors = await asyncio.gather(*(self._try_render(response) for response in responses))
        return {
            response.url: error for response, error in zip(responses, errors, strict=True) if error
        }

    async def _try_render(self, response: HttpResponse) -> RenderError | None:
        name = display_url(response.url)
        try:
            await self._render(response)
        except TimeoutError:
            return RenderError(f"Rendering {name} took too long.")
        except Exception as exc:
            return RenderError(f"Could not render {name}: {_first_line(exc)}")
        return None

    async def _render(self, response: HttpResponse) -> None:
        browser = await self._usable_browser()
        async with asyncio.timeout(_OPEN_SECONDS):
            context = await browser.new_context(service_workers="block", accept_downloads=False)
        visit = _PageVisit(response)
        try:
            await self._visit(context, visit)
        finally:
            visit.closed = True
            await self._close_context(browser, context)

    async def _usable_browser(self) -> Browser:
        """Return the running browser, starting a new one if it has crashed."""
        async with self._restart_lock:
            if self._playwright is None or self._browser is None:
                raise RenderError("The browser is not running.")
            if not self._browser.is_connected():
                self._browser = await self._launch(self._playwright)
            return self._browser

    async def _close_context(self, browser: Browser, context: BrowserContext) -> None:
        try:
            await asyncio.wait_for(context.close(), _GRACE_SECONDS)
        except Exception as exc:
            # A page that cannot be closed would keep using the CPU.
            logger.debug("Restarting the browser: %s", exc)
            with contextlib.suppress(Exception):
                await asyncio.wait_for(browser.close(), _GRACE_SECONDS)

    async def _visit(self, context: BrowserContext, visit: _PageVisit) -> None:
        async def handle(route: Route) -> None:
            visit.pending += 1
            try:
                await self._answer(route, page, visit)
            except Exception as exc:
                # The page was closed while its request was being answered.
                logger.debug("Request made by a page was dropped: %s", _first_line(exc))
            finally:
                visit.pending -= 1
                visit.last_activity = time.monotonic()

        async with asyncio.timeout(_OPEN_SECONDS):
            page = await context.new_page()
            await context.route("**/*", handle)
        await self._load(page, visit)

        async with asyncio.timeout(_GRACE_SECONDS):
            html = await page.content()
            links = await page.locator(_LINK_SELECTOR).evaluate_all(
                _READ_LINKS, _MAX_LINKS_PER_PAGE
            )
        if not page.url.startswith(("http://", "https://")):
            address = truncate(redact_text(page.url), 100)
            raise RenderError(f"a script replaced the page with {address}")

        rendered = parse_html(html)
        # The browser has resolved these URLs. Where the page tried to go counts too.
        candidates = [*links, *visit.navigations, page.url]
        rendered.links = [
            url for url in candidates if isinstance(url, str) and len(url) <= MAX_URL_LENGTH
        ]
        visit.response.add_rendered(rendered, url=(visit.navigations or [page.url])[-1])
        if visit.unfinished:
            self._unfinished.add(visit.response.url)

    async def _load(self, page: Page, visit: _PageVisit) -> None:
        """
        Load a page and wait until it stops requesting data, or its time is up.

        The rate limit makes requests wait for their turn, also for those of other
        pages. A page gets extra time for that, or busy pages would never finish.

        Playwright's own load states are not used, because they never arrive on a page
        that tries to navigate elsewhere.
        """
        url = visit.response.url
        deadline = self._loop.time() + self._config.timeout
        requests_before = self._client.request_count
        try:
            async with asyncio.timeout_at(deadline) as limit:
                await page.goto(url, wait_until="commit", timeout=0)
                while visit.pending or time.monotonic() - visit.last_activity < _QUIET_SECONDS:
                    if self._should_stop():
                        raise TimeoutError
                    requests = self._client.request_count - requests_before
                    limit.reschedule(deadline + requests / self._config.requests_per_second)
                    await asyncio.sleep(_POLL_SECONDS)
                    asked = time.monotonic()
                    await page.evaluate("0")  # Answered once running scripts are done.
                    if time.monotonic() - asked > _POLL_SECONDS:
                        visit.last_activity = time.monotonic()
        except TimeoutError:
            visit.unfinished = True
            logger.debug("Page was still loading after its time limit: %s", display_url(url))
        except Exception as exc:
            # Raised when a script navigates away early. What was built so far counts.
            logger.debug("Page did not load completely: %s", _first_line(exc))

    # ------------------------------------------------------------------
    # Requests made by pages
    # ------------------------------------------------------------------

    async def _answer(self, route: Route, page: Page, visit: _PageVisit) -> None:
        """Decide what a page receives for a request."""
        request = route.request
        if request.is_navigation_request():
            await self._answer_navigation(route, page, visit)
        elif request.resource_type == "stylesheet":
            # Some scripts wait for their styles, but the styles do not matter.
            await route.fulfill(status=200, content_type="text/css", body="")
        elif request.resource_type not in _FETCHED_RESOURCE_TYPES:
            await route.abort()
        elif resource := await self._fetch(request, visit):
            await _fulfill(route, resource)
        else:
            self._blocked.add((request.method, request.url.partition("?")[0]))
            await route.abort()

    async def _answer_navigation(self, route: Route, page: Page, visit: _PageVisit) -> None:
        request = route.request
        if request.frame != page.main_frame:
            await route.abort()  # Frames and new windows.
        elif not visit.served:
            visit.served = True
            await _fulfill(route, visit.response)
        else:
            # Staying on the page keeps its findings and its URL together. The
            # destination is crawled as a link instead. "No Content" leaves the page
            # as it is, while aborting would replace it with an error page.
            if request.method == "GET":
                visit.navigations.append(request.url)
            await route.fulfill(status=204)

    async def _fetch(self, request: Request, visit: _PageVisit) -> HttpResponse | None:
        """Fetch a resource through the HTTP client. Returns None if it is not allowed."""
        visit.request_count += 1
        if request.method != "GET" or visit.request_count > _MAX_REQUESTS_PER_PAGE:
            return None
        headers = {k: v for k, v in request.headers.items() if k.lower() in _FORWARDED_HEADERS}
        if request.resource_type != "script":
            return await self._send(request.url, headers, visit)

        # Pages of one site share most of their scripts.
        task = self._scripts.get(request.url)
        if task is None:
            task = asyncio.create_task(self._fetch_script(request.url, headers))
            self._scripts[request.url] = task
            if len(self._script_urls) < _MAX_SCRIPT_URLS:
                # One character more than allowed, so that it still counts as too long.
                self._script_urls[request.url[: MAX_URL_LENGTH + 1]] = None
        return await asyncio.shield(task)

    async def _fetch_script(self, url: str, headers: dict[str, str]) -> HttpResponse | None:
        script = await self._send(url, headers)
        if script is None or script.status_code >= 500:
            self._scripts.pop(url, None)  # May work when the next page asks for it.
            return script
        self._script_bytes += len(script.body)
        if self._script_bytes > _MAX_CACHED_SCRIPT_BYTES:
            self._scripts.clear()
            self._script_bytes = 0
        return script

    async def _send(
        self, url: str, headers: dict[str, str], visit: _PageVisit | None = None
    ) -> HttpResponse | None:
        """
        Send a request, unless the page that wanted it is gone when its turn comes.

        The client blocks, so it runs in a thread. Python waits for the threads of an
        executor before it exits, but not for daemon threads: a server that does not
        answer cannot delay the end of the program.
        """
        async with self._slots:
            if visit is not None and visit.closed:
                return None
            answer: asyncio.Future[HttpResponse | None] = self._loop.create_future()

            def send() -> None:
                response = self._get(url, headers)
                with contextlib.suppress(RuntimeError):  # The renderer was closed meanwhile.
                    self._loop.call_soon_threadsafe(_set_answer, answer, response)

            threading.Thread(target=send, daemon=True).start()
            return await answer

    def _get(self, url: str, headers: dict[str, str]) -> HttpResponse | None:
        try:
            return self._client.get(url, headers=headers)
        except Exception as exc:
            logger.debug("Request made by a page was not answered: %s", exc)
            return None


def _log_loop_error(_: asyncio.AbstractEventLoop, context: dict[str, Any]) -> None:
    """Log errors that nobody waits for, such as those of a page that was given up."""
    logger.debug("In the browser's event loop: %s", context.get("exception") or context["message"])


def _set_answer(answer: asyncio.Future[HttpResponse | None], response: HttpResponse | None) -> None:
    if not answer.done():
        answer.set_result(response)


async def _fulfill(route: Route, response: HttpResponse) -> None:
    headers = {k: v for k, v in response.headers.items() if k not in _DROPPED_HEADERS}
    await route.fulfill(status=response.status_code, headers=headers, body=response.body)


def _is_missing(exc: Exception) -> bool:
    """Return True if a browser could not be started because it is not installed."""
    text = str(exc).lower()
    return "executable doesn't exist" in text or "is not found at" in text


def _is_sandbox_problem(exc: Exception) -> bool:
    text = str(exc).lower()
    return "usable sandbox" in text or "sandboxing failed" in text or "running as root" in text


def _first_line(exc: BaseException) -> str:
    """Return the first line of an error. Playwright adds long call logs after it."""
    return (str(exc).strip() or type(exc).__name__).splitlines()[0]
