"""
Integration tests for the PassiveCrawler.

Tests verify crawler behavior using httpx mock transports:
  - BFS traversal of linked pages.
  - Deduplication: the same URL is never fetched twice.
  - Scope enforcement: out-of-scope links are not followed.
  - Depth limiting: pages beyond max_depth are skipped.
  - Page budget: crawl stops when max_pages is reached.
  - Error handling: fetch errors call on_error and continue crawling.
  - Non-HTML responses are fetched but not parsed for links.
  - Fragment URLs are stripped before deduplication.

No live network requests are made.
"""

from __future__ import annotations

import threading
from collections.abc import Callable, Sequence

import httpx
import pytest

from zelythion.config import ScanConfig
from zelythion.crawler import (
    CrawlIterator,
    PassiveCrawler,
    RenderCallback,
    dedup_key,
    extract_links,
)
from zelythion.errors import RenderError, ZelythionError
from zelythion.http_client import BoundedHttpClient, HttpResponse
from zelythion.page import parse_html
from zelythion.scope import ScopeSpec, ScopeValidator

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

HandlerFn = Callable[[httpx.Request], httpx.Response]


def _make_client_and_scope(
    transport: httpx.BaseTransport,
    target: str = "https://example.com",
    max_pages: int = 20,
    max_depth: int = 3,
    max_requests: int = 100,
) -> tuple[BoundedHttpClient, ScopeSpec]:
    config = ScanConfig(
        target=target,
        max_pages=max_pages,
        max_depth=max_depth,
        max_requests=max_requests,
        requests_per_second=50.0,  # Fast for tests.
    )
    scope = ScopeValidator().build_scope_from_target(target)
    return BoundedHttpClient(config=config, scope=scope, transport=transport), scope


def _transport(handler: HandlerFn) -> httpx.MockTransport:
    return httpx.MockTransport(handler)


def _html_with_links(*hrefs: str) -> bytes:
    links = "".join(f'<a href="{href}">link</a>' for href in hrefs)
    return f"<html><body>{links}</body></html>".encode()


# ---------------------------------------------------------------------------
# extract_links utility tests
# ---------------------------------------------------------------------------


class TestExtractLinks:
    def test_extracts_absolute_link(self) -> None:
        html = '<a href="https://example.com/page">link</a>'
        links = extract_links(parse_html(html), "https://example.com/")
        assert "https://example.com/page" in links

    def test_resolves_relative_link(self) -> None:
        html = '<a href="/about">About</a>'
        links = extract_links(parse_html(html), "https://example.com/")
        assert "https://example.com/about" in links

    def test_strips_fragment(self) -> None:
        html = '<a href="/page#section">link</a>'
        links = extract_links(parse_html(html), "https://example.com/")
        assert "https://example.com/page" in links
        assert any("#" in link for link in links) is False

    def test_ignores_javascript_href(self) -> None:
        html = '<a href="javascript:void(0)">click</a>'
        links = extract_links(parse_html(html), "https://example.com/")
        assert links == []

    def test_ignores_mailto_href(self) -> None:
        html = '<a href="mailto:user@example.com">email</a>'
        links = extract_links(parse_html(html), "https://example.com/")
        assert links == []

    def test_ignores_empty_href(self) -> None:
        html = '<a href="">empty</a>'
        links = extract_links(parse_html(html), "https://example.com/")
        assert links == []

    def test_extracts_canonical_link(self) -> None:
        html = '<link rel="canonical" href="https://example.com/canonical">'
        links = extract_links(parse_html(html), "https://example.com/")
        assert "https://example.com/canonical" in links

    def test_does_not_extract_script_src(self) -> None:
        html = '<script src="https://example.com/app.js"></script>'
        links = extract_links(parse_html(html), "https://example.com/")
        assert links == []


# ---------------------------------------------------------------------------
# dedup_key utility tests
# ---------------------------------------------------------------------------


class TestDedupKey:
    def test_strips_trailing_slash(self) -> None:
        assert dedup_key("https://example.com/page/") == "https://example.com/page"

    def test_preserves_root_slash(self) -> None:
        assert dedup_key("https://example.com/") == "https://example.com/"

    def test_lowercases_scheme(self) -> None:
        result = dedup_key("HTTPS://example.com/")
        assert result.startswith("https://")

    def test_strips_fragment(self) -> None:
        result = dedup_key("https://example.com/page#section")
        assert "#" not in result

    def test_preserves_query_string(self) -> None:
        result = dedup_key("https://example.com/page?q=test&sort=asc")
        assert "q=test" in result


# ---------------------------------------------------------------------------
# PassiveCrawler integration tests
# ---------------------------------------------------------------------------


class TestPassiveCrawlerBasic:
    def test_crawls_start_url(self) -> None:
        def handler(req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                content=b"<html><body>Home</body></html>",
                headers={"content-type": "text/html"},
            )

        config = ScanConfig(target="https://example.com", max_pages=5, max_depth=1)
        with _make_client_and_scope(_transport(handler))[0] as client:
            scope = ScopeValidator().build_scope_from_target("https://example.com")
            crawler = PassiveCrawler(config=config, scope=scope, client=client)
            results = list(crawler.crawl("https://example.com/"))

        assert len(results) >= 1
        assert results[0].url == "https://example.com/"

    def test_follows_same_origin_links(self) -> None:
        pages_served: list[str] = []

        def handler(req: httpx.Request) -> httpx.Response:
            url_str = str(req.url)
            pages_served.append(url_str)
            if "page2" not in url_str:
                body = _html_with_links("/page2")
            else:
                body = b"<html><body>Page 2</body></html>"
            return httpx.Response(200, content=body, headers={"content-type": "text/html"})

        config = ScanConfig(target="https://example.com", max_pages=10, max_depth=2)
        client, scope = _make_client_and_scope(_transport(handler), max_pages=10, max_depth=2)
        with client:
            crawler = PassiveCrawler(config=config, scope=scope, client=client)
            results = list(crawler.crawl("https://example.com/"))

        urls_crawled = {r.url for r in results}
        assert "https://example.com/page2" in urls_crawled

    def test_does_not_crawl_same_url_twice(self) -> None:
        fetch_count: dict[str, int] = {}

        def handler(req: httpx.Request) -> httpx.Response:
            url_str = str(req.url)
            fetch_count[url_str] = fetch_count.get(url_str, 0) + 1
            # Page links back to itself and to another page.
            body = _html_with_links("/", "/page2")
            return httpx.Response(200, content=body, headers={"content-type": "text/html"})

        config = ScanConfig(target="https://example.com", max_pages=10, max_depth=2)
        client, scope = _make_client_and_scope(_transport(handler), max_pages=10, max_depth=2)
        with client:
            crawler = PassiveCrawler(config=config, scope=scope, client=client)
            list(crawler.crawl("https://example.com/"))

        # No URL should be fetched more than once.
        for url, count in fetch_count.items():
            assert count == 1, f"{url!r} was fetched {count} times"

    def test_page_budget_respected(self) -> None:
        def handler(req: httpx.Request) -> httpx.Response:
            # Each page links to 5 more pages.
            path = str(req.url).split("/")[-1]
            n = int(path) if path.isdigit() else 0
            links = [f"/{n * 10 + i}" for i in range(5)]
            body = _html_with_links(*links)
            return httpx.Response(200, content=body, headers={"content-type": "text/html"})

        config = ScanConfig(target="https://example.com", max_pages=5, max_depth=5)
        client, scope = _make_client_and_scope(_transport(handler), max_pages=5, max_depth=5)
        with client:
            crawler = PassiveCrawler(config=config, scope=scope, client=client)
            results = list(crawler.crawl("https://example.com/0"))

        assert len(results) <= 5

    def test_depth_limit_respected(self) -> None:
        def handler(req: httpx.Request) -> httpx.Response:
            path = str(req.url).split("/")[-1]
            depth = int(path) if path.isdigit() else 0
            body = _html_with_links(f"/{depth + 1}")
            return httpx.Response(200, content=body, headers={"content-type": "text/html"})

        config = ScanConfig(target="https://example.com", max_pages=20, max_depth=2)
        client, scope = _make_client_and_scope(_transport(handler), max_pages=20, max_depth=2)
        with client:
            crawler = PassiveCrawler(config=config, scope=scope, client=client)
            results = list(crawler.crawl("https://example.com/0"))

        # max_depth=2 means pages at depth 0, 1, 2 are crawled; depth 3 is skipped.
        for result in results:
            assert result.depth <= 2

    def test_out_of_scope_links_not_followed(self) -> None:
        def handler(req: httpx.Request) -> httpx.Response:
            body = _html_with_links(
                "https://evil.com/steal",
                "https://example.com/safe",
            )
            return httpx.Response(200, content=body, headers={"content-type": "text/html"})

        fetched_urls: list[str] = []
        original_handler = handler

        def tracking_handler(req: httpx.Request) -> httpx.Response:
            fetched_urls.append(str(req.url))
            return original_handler(req)

        config = ScanConfig(target="https://example.com", max_pages=10, max_depth=2)
        client, scope = _make_client_and_scope(
            _transport(tracking_handler), max_pages=10, max_depth=2
        )
        with client:
            crawler = PassiveCrawler(config=config, scope=scope, client=client)
            list(crawler.crawl("https://example.com/"))

        assert all("evil.com" not in url for url in fetched_urls)

    def test_non_html_response_not_parsed_for_links(self) -> None:
        def handler(req: httpx.Request) -> httpx.Response:
            if str(req.url).endswith("/data.json"):
                return httpx.Response(
                    200,
                    content=b'{"link": "/secret-page"}',
                    headers={"content-type": "application/json"},
                )
            body = b'<html><body><a href="/data.json">Data</a></body></html>'
            return httpx.Response(200, content=body, headers={"content-type": "text/html"})

        config = ScanConfig(target="https://example.com", max_pages=10, max_depth=2)
        fetched: list[str] = []

        def tracking(req: httpx.Request) -> httpx.Response:
            fetched.append(str(req.url))
            return handler(req)

        client, scope = _make_client_and_scope(_transport(tracking), max_pages=10, max_depth=2)
        with client:
            crawler = PassiveCrawler(config=config, scope=scope, client=client)
            list(crawler.crawl("https://example.com/"))

        # /secret-page should NOT have been fetched (it's only in JSON, not in HTML).
        assert "/secret-page" not in " ".join(fetched)

    def test_crawl_error_calls_on_error_callback(self) -> None:
        errors_reported: list[tuple[str, Exception]] = []

        def handler(req: httpx.Request) -> httpx.Response:
            body = _html_with_links("/fails", "/ok")
            if str(req.url).endswith("/fails"):
                raise httpx.ConnectError("connection refused")
            if str(req.url).endswith("/ok"):
                return httpx.Response(
                    200, content=b"<html>OK</html>", headers={"content-type": "text/html"}
                )
            return httpx.Response(200, content=body, headers={"content-type": "text/html"})

        def on_error(url: str, exc: Exception) -> None:
            errors_reported.append((url, exc))

        config = ScanConfig(target="https://example.com", max_pages=10, max_depth=2)
        client, scope = _make_client_and_scope(_transport(handler), max_pages=10, max_depth=2)
        with client:
            crawler = PassiveCrawler(config=config, scope=scope, client=client, on_error=on_error)
            list(crawler.crawl("https://example.com/"))

        # The error callback must have been called for /fails.
        assert any("/fails" in url for url, _ in errors_reported)

    def test_summary_records_pages_crawled(self) -> None:
        def handler(req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200, content=b"<html>page</html>", headers={"content-type": "text/html"}
            )

        config = ScanConfig(target="https://example.com", max_pages=5, max_depth=0)
        client, scope = _make_client_and_scope(_transport(handler), max_pages=5, max_depth=0)
        with client:
            crawler = PassiveCrawler(config=config, scope=scope, client=client)
            it = crawler.crawl("https://example.com/")
            results = list(it)

        assert it.summary.pages_crawled == len(results)
        assert it.summary.pages_crawled >= 1


# ---------------------------------------------------------------------------
# Queueing, redirects, and budgets
# ---------------------------------------------------------------------------


class _Site:
    """A mock site: maps paths to responses and records every request."""

    def __init__(self, pages: dict[str, httpx.Response | list[str]]) -> None:
        self._pages = pages
        self.requested: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requested.append(request.url.path)
        page = self._pages.get(request.url.path)
        if page is None:
            return httpx.Response(404)
        if isinstance(page, httpx.Response):
            return page
        return httpx.Response(
            200, content=_html_with_links(*page), headers={"content-type": "text/html"}
        )

    def crawl(
        self,
        max_pages: int = 20,
        max_depth: int = 3,
        max_requests: int = 100,
        max_concurrency: int = 5,
        render: RenderCallback | None = None,
    ) -> tuple[list[str], CrawlIterator, list[str]]:
        """Crawl from the root and return (final paths, iterator, errors)."""
        target = "https://example.com/"
        config = ScanConfig(
            target=target,
            max_pages=max_pages,
            max_depth=max_depth,
            max_requests=max_requests,
            max_concurrency=max_concurrency,
            requests_per_second=50.0,
        )
        scope = ScopeValidator().build_scope_from_target(target)
        errors: list[str] = []
        with BoundedHttpClient(config, scope, _transport(self)) as client:
            crawler = PassiveCrawler(
                config,
                scope,
                client,
                on_error=lambda url, exc: errors.append(f"{url}: {exc}"),
                render=render,
            )
            pages = crawler.crawl(target)
            paths = [httpx.URL(page.url).path for page in pages]
        return paths, pages, errors


def _redirect(location: str, **headers: str) -> httpx.Response:
    return httpx.Response(302, headers={"location": location, **headers})


class TestQueueing:
    def test_results_are_breadth_first_whatever_the_concurrency(self) -> None:
        pages: dict[str, httpx.Response | list[str]] = {
            "/": ["/a", "/b", "/c"],
            "/a": ["/a1", "/a2"],
            "/b": ["/b1", "/a1"],
            "/c": [],
            "/a1": [],
            "/a2": [],
            "/b1": [],
        }
        expected = ["/", "/a", "/b", "/c", "/a1", "/a2", "/b1"]
        for concurrency in (1, 2, 5):
            paths, _, _ = _Site(pages).crawl(max_concurrency=concurrency)
            assert paths == expected

    def test_pages_are_fetched_concurrently(self) -> None:
        # Each leaf blocks until all three are in flight, so a sequential crawl
        # would break the barrier.
        barrier = threading.Barrier(3, timeout=5)
        daemons: list[bool] = []

        class Blocking(_Site):
            def __call__(self, request: httpx.Request) -> httpx.Response:
                response = super().__call__(request)
                if request.url.path != "/":
                    daemons.append(threading.current_thread().daemon)
                    barrier.wait()
                return response

        site = Blocking({"/": ["/a", "/b", "/c"], "/a": [], "/b": [], "/c": []})
        paths, _, errors = site.crawl()
        assert paths == ["/", "/a", "/b", "/c"]
        assert errors == []
        assert daemons == [True] * 3  # A server that hangs cannot delay the exit.

    def test_unexpected_errors_are_not_lost_in_a_thread(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        get = BoundedHttpClient.get

        def broken(client: BoundedHttpClient, url: str) -> HttpResponse:
            if url.endswith("/b"):
                raise RuntimeError("a bug")
            return get(client, url)

        monkeypatch.setattr(BoundedHttpClient, "get", broken)
        with pytest.raises(RuntimeError, match="a bug"):
            _Site({"/": ["/a", "/b"], "/a": []}).crawl()

    def test_page_budget_is_exact_and_leftovers_are_counted(self) -> None:
        site = _Site({"/": [f"/{n}" for n in range(10)], **{f"/{n}": [] for n in range(10)}})
        paths, pages, _ = site.crawl(max_pages=4)
        assert len(paths) == 4
        assert len(site.requested) == 4
        assert pages.summary.urls_skipped_budget == 7

    def test_request_budget_stops_the_crawl_without_errors(self) -> None:
        site = _Site({"/": [f"/{n}" for n in range(9)], **{f"/{n}": [] for n in range(9)}})
        paths, pages, errors = site.crawl(max_requests=3, max_concurrency=1)
        assert len(paths) == 3
        assert errors == []
        assert pages.summary.urls_skipped_budget == 7

    def test_redirects_can_exhaust_the_request_budget(self) -> None:
        site = _Site({"/": ["/a", "/b"], "/a": _redirect("/a2"), "/a2": [], "/b": []})
        paths, pages, errors = site.crawl(max_requests=3, max_concurrency=1)
        assert paths == ["/", "/a2"]
        assert errors == []
        assert pages.summary.urls_skipped_budget == 1

    def test_queue_is_bounded_on_link_farms(self) -> None:
        site = _Site({"/": [f"/{n}" for n in range(5000)]})
        _, pages, _ = site.crawl(max_pages=1, max_requests=10)
        assert pages._queued == 10
        assert pages.summary.urls_skipped_budget == 5000


class TestRendering:
    def test_only_new_html_pages_are_rendered(self) -> None:
        site = _Site(
            {
                "/": ["/a", "/old", "/data", "/missing"],
                "/a": [],
                "/old": _redirect("/a"),
                "/data": httpx.Response(200, headers={"content-type": "application/json"}),
            }
        )
        batches: list[list[str]] = []

        def render(pages: Sequence[HttpResponse]) -> dict[str, ZelythionError]:
            batches.append([httpx.URL(page.url).path for page in pages])
            return {}

        site.crawl(render=render)
        assert batches == [["/"], ["/a"]]

    def test_links_added_by_scripts_are_followed(self) -> None:
        def render(pages: Sequence[HttpResponse]) -> dict[str, ZelythionError]:
            for page in pages:
                page.add_rendered(parse_html('<a href="/added">x</a>'), page.url)
            return {}

        site = _Site({"/": ["/served"], "/served": [], "/added": []})
        paths, _, errors = site.crawl(render=render)
        assert paths == ["/", "/served", "/added"]
        assert errors == []

    def test_page_that_fails_is_reported_and_still_scanned(self) -> None:
        def render(pages: Sequence[HttpResponse]) -> dict[str, ZelythionError]:
            return {page.url: RenderError("stuck") for page in pages if page.url.endswith("/a")}

        paths, _, errors = _Site({"/": ["/a"], "/a": ["/b"], "/b": []}).crawl(render=render)
        assert paths == ["/", "/a", "/b"]
        assert errors == ["https://example.com/a: stuck"]

    def test_pages_that_were_fetched_survive_an_interruption(self) -> None:
        def render(pages: Sequence[HttpResponse]) -> dict[str, ZelythionError]:
            raise KeyboardInterrupt

        target = "https://example.com/"
        config = ScanConfig(target=target)
        scope = ScopeValidator().build_scope_from_target(target)
        with BoundedHttpClient(config, scope, _transport(_Site({"/": ["/a"]}))) as client:
            pages = PassiveCrawler(config, scope, client, render=render).crawl(target)
            assert next(pages).url == target
            with pytest.raises(KeyboardInterrupt):
                next(pages)


class TestRedirectsWhileCrawling:
    def test_relative_links_resolve_against_the_final_url(self) -> None:
        site = _Site({"/": _redirect("/docs/"), "/docs/": ["intro"], "/docs/intro": []})
        paths, _, _ = site.crawl()
        assert paths == ["/docs/", "/docs/intro"]

    def test_page_reached_by_redirect_not_fetched_again(self) -> None:
        site = _Site({"/": ["/old", "/new"], "/old": _redirect("/new"), "/new": []})
        paths, _, _ = site.crawl(max_concurrency=1)
        assert paths == ["/", "/new"]
        assert site.requested.count("/new") == 1

    def test_known_page_does_not_use_up_the_page_budget(self) -> None:
        login = httpx.Response(200, headers={"set-cookie": "sid=1"})
        links = {f"/{n}": _redirect("/login") for n in range(10)}
        site = _Site({"/": [*links, "/last"], **links, "/login": login, "/last": []})
        paths, pages, _ = site.crawl(max_pages=3, max_concurrency=1)
        assert paths == ["/", "/login", "/last"]
        assert pages.summary.pages_crawled == 3

    def test_known_page_returned_again_for_cookies_set_by_the_redirect(self) -> None:
        old = _redirect("/", **{"set-cookie": "visited=1"})
        paths, pages, _ = _Site({"/": ["/old"], "/old": old}).crawl()
        assert paths == ["/", "/"]
        assert pages.summary.pages_crawled == 1

    def test_link_redirecting_out_of_scope_is_not_an_error(self) -> None:
        site = _Site({"/": ["/away"], "/away": _redirect("https://other.example/")})
        paths, pages, errors = site.crawl()
        assert paths == ["/"]
        assert errors == []
        assert pages.summary.urls_skipped_scope == 1

    def test_start_url_redirecting_out_of_scope_is_an_error(self) -> None:
        paths, _, errors = _Site({"/": _redirect("https://www.example.com/")}).crawl()
        assert paths == []
        assert len(errors) == 1
        assert "www.example.com" in errors[0]


class TestExtractLinksEdgeCases:
    def test_base_href_honoured(self) -> None:
        page = parse_html('<base href="/app/"><a href="page">x</a>')
        assert extract_links(page, "https://example.com/") == ["https://example.com/app/page"]

    def test_only_web_schemes_returned_once_each(self) -> None:
        page = parse_html(
            '<a href="JavaScript:alert(1)"><a href="data:text/html,x"><a href="ftp://a/">'
            '<a href="/x#one"><a href="/x#two"><a href="http://[broken">'
        )
        assert extract_links(page, "https://example.com/") == ["https://example.com/x"]
