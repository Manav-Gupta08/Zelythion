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

from collections.abc import Callable

import httpx

from zelythion.config import ScanConfig
from zelythion.crawler import PassiveCrawler, extract_links, normalize_url
from zelythion.http_client import BoundedHttpClient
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
    client = BoundedHttpClient(config=config, scope=scope)
    client._client = httpx.Client(
        transport=transport,
        verify=False,
        follow_redirects=False,
        max_redirects=0,
    )
    return client, scope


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
        links = extract_links(html, "https://example.com/")
        assert "https://example.com/page" in links

    def test_resolves_relative_link(self) -> None:
        html = '<a href="/about">About</a>'
        links = extract_links(html, "https://example.com/")
        assert "https://example.com/about" in links

    def test_strips_fragment(self) -> None:
        html = '<a href="/page#section">link</a>'
        links = extract_links(html, "https://example.com/")
        assert "https://example.com/page" in links
        assert any("#" in link for link in links) is False

    def test_ignores_javascript_href(self) -> None:
        html = '<a href="javascript:void(0)">click</a>'
        links = extract_links(html, "https://example.com/")
        assert links == []

    def test_ignores_mailto_href(self) -> None:
        html = '<a href="mailto:user@example.com">email</a>'
        links = extract_links(html, "https://example.com/")
        assert links == []

    def test_ignores_empty_href(self) -> None:
        html = '<a href="">empty</a>'
        links = extract_links(html, "https://example.com/")
        assert links == []

    def test_extracts_canonical_link(self) -> None:
        html = '<link rel="canonical" href="https://example.com/canonical">'
        links = extract_links(html, "https://example.com/")
        assert "https://example.com/canonical" in links

    def test_does_not_extract_script_src(self) -> None:
        html = '<script src="https://example.com/app.js"></script>'
        links = extract_links(html, "https://example.com/")
        assert links == []


# ---------------------------------------------------------------------------
# normalize_url utility tests
# ---------------------------------------------------------------------------


class TestNormalizeUrl:
    def test_strips_trailing_slash(self) -> None:
        assert normalize_url("https://example.com/page/") == "https://example.com/page"

    def test_preserves_root_slash(self) -> None:
        assert normalize_url("https://example.com/") == "https://example.com/"

    def test_lowercases_scheme(self) -> None:
        result = normalize_url("HTTPS://example.com/")
        assert result.startswith("https://")

    def test_strips_fragment(self) -> None:
        result = normalize_url("https://example.com/page#section")
        assert "#" not in result

    def test_preserves_query_string(self) -> None:
        result = normalize_url("https://example.com/page?q=test&sort=asc")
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
        client, scope = _make_client_and_scope(_transport(handler), max_pages=10, max_depth=2)
        fetched: list[str] = []

        def tracking(req: httpx.Request) -> httpx.Response:
            fetched.append(str(req.url))
            return handler(req)

        client._client = httpx.Client(
            transport=_transport(tracking),
            verify=False,
            follow_redirects=False,
            max_redirects=0,
        )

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
