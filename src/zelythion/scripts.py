"""
Loading of the script files that pages use.

The crawler follows links, so it does not see the files that pages load. Those of the
site itself are loaded here once all pages are done, so that they never take requests
away from pages. They go through the same HTTP client, with the same scope and limits.

Files are loaded one after the other. The rate limit allows little more, and this way a
scan stops soon after its time is up, and no file is requested again that a redirect has
led to before.
"""

from __future__ import annotations

import logging
import urllib.parse
from collections.abc import Callable, Iterable, Iterator, Mapping

import httpx

from zelythion.errors import (
    ExcludedUrlError,
    RedirectOutOfScopeError,
    RequestBudgetExceededError,
    ScopeError,
    ZelythionError,
)
from zelythion.http_client import BoundedHttpClient, HttpResponse
from zelythion.page import HtmlPage
from zelythion.scope import MAX_URL_LENGTH, ScopeSpec, ScopeValidator, normalize_url

logger = logging.getLogger(__name__)

# Limits memory use on sites that generate endless script addresses.
_MAX_TRACKED_URLS = 20_000

_SCRIPT_EXTENSIONS = (".js", ".mjs")


def script_urls(page: HtmlPage, page_url: str) -> list[str]:
    """Return the unique absolute URLs of the script files that a page loads."""
    urls: dict[str, None] = {}
    base_url = page.base_url(page_url)
    for resource in page.resources:
        if resource.kind not in ("script", "link"):
            continue
        try:
            url = urllib.parse.urldefrag(urllib.parse.urljoin(base_url, resource.url)).url
            path = urllib.parse.urlsplit(url).path
        except ValueError:
            continue
        # <link> also preloads scripts, but mostly loads icons and the like.
        if resource.kind == "link" and not path.lower().endswith(_SCRIPT_EXTENSIONS):
            continue
        if url.lower().startswith(("http://", "https://")):
            urls[url] = None
    return list(urls)


def _as_sent(url: str) -> str:
    """Return the one spelling that all spellings of a URL have when they are requested."""
    url = normalize_url(url)
    try:
        return str(httpx.URL(url))  # Resolves "/../", and encodes spaces and the like.
    except httpx.InvalidURL:
        return url


class ScriptLoader:
    """
    Collects the script files of pages, and loads each of them once.

    Args:
        client: Sends the requests.
        scope: Files outside of it are counted, but not loaded.
        validator: Decides what is in scope.
    """

    def __init__(
        self, client: BoundedHttpClient, scope: ScopeSpec, validator: ScopeValidator
    ) -> None:
        self._client = client
        self._scope = scope
        self._validator = validator
        self._queue: dict[str, None] = {}
        self._seen: set[str] = set()  # As written in pages, to look at each only once.
        self._done: set[str] = set()  # Everything that was requested, also as a page.
        self._failed_pages: set[str] = set()
        self._ignored = 0  # Files beyond the number that is tracked.

        self.outside_scope: set[str] = set()
        self.excluded: set[str] = set()
        self.failed: set[str] = set()

    @property
    def remaining(self) -> list[str]:
        """Files that are still to be loaded."""
        return [url for url in self._queue if url not in self._done]

    @property
    def remaining_count(self) -> int:
        return len(self.remaining) + self._ignored

    def add_page(self, response: HttpResponse) -> None:
        """Remember the script files of a page, and that the page itself has been loaded."""
        requested = (response.redirect_chain or [response.url])[0]
        if urllib.parse.urlsplit(requested).path.lower().endswith(_SCRIPT_EXTENSIONS):
            response.is_script = True  # Linked, such as in a list of downloads.
        # The checks may have ignored other files, so load them again if they are scripts.
        if response.is_script or response.is_html():
            self._mark_done(response)
        if response.is_html():
            self.add(script_urls(response.page, response.url))

    def add_failed_page(self, url: str) -> None:
        """Remember that a page could not be loaded, in case it is a script file too."""
        self._failed_pages.add(_as_sent(url))

    def add(self, urls: Iterable[str]) -> None:
        """Remember the addresses of script files."""
        for url in urls:
            if len(url) > MAX_URL_LENGTH:
                self._track(self.failed, url[:MAX_URL_LENGTH])
                continue
            if url in self._seen:
                continue
            if len(self._seen) < _MAX_TRACKED_URLS:
                self._seen.add(url)
            try:
                in_scope = _as_sent(self._validator.validate_url_in_scope(url, self._scope))
            except ExcludedUrlError:
                self._track(self.excluded, _as_sent(url))
            except ScopeError:
                self._track(self.outside_scope, self._spelling(url))
            else:
                if len(self._queue) < _MAX_TRACKED_URLS:
                    self._queue[in_scope] = None
                elif in_scope not in self._queue:
                    self._ignored += 1

    def load(
        self, should_stop: Callable[[], bool], loaded: Mapping[str, HttpResponse]
    ) -> Iterator[HttpResponse]:
        """
        Yield the files, until all are loaded or a limit is reached.

        Args:
            should_stop: Asked before every file.
            loaded: Files that do not need to be requested again, by URL.
        """
        known = {_as_sent(url): response for url, response in loaded.items()}
        # What is known already comes first, since it costs no request.
        for url in sorted(self._queue, key=lambda url: url not in known):
            if url in self._done:
                continue
            if should_stop():
                return
            if url in self._failed_pages:
                self._fail(url, self.failed)
                continue
            try:
                response = known.pop(url, None) or self._client.get(url)
            except RequestBudgetExceededError:
                return
            except RedirectOutOfScopeError as exc:
                is_excluded = isinstance(exc.__cause__, ExcludedUrlError)
                self._fail(url, self.excluded if is_excluded else self.outside_scope)
            except ZelythionError as exc:
                logger.warning("%s", exc)
                self._fail(url, self.failed)
            else:
                yield response
                # Not before, so that a file whose search is interrupted still remains.
                self._done.add(url)
                self._mark_done(response)

    @staticmethod
    def _spelling(url: str) -> str:
        try:
            return _as_sent(url)
        except ValueError:
            return url  # Out of scope because it is malformed.

    def _mark_done(self, response: HttpResponse) -> None:
        self._done.update(_as_sent(url) for url in (*response.redirect_chain, response.url))

    def _fail(self, url: str, reason: set[str]) -> None:
        self._done.add(url)
        reason.add(url)

    def _track(self, urls: set[str], url: str) -> None:
        if len(urls) < _MAX_TRACKED_URLS:
            urls.add(url)
