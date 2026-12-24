"""
Zelythion HTML page model.

A page is parsed once, and the crawler and every body-based check share the
result. The parser is the standard library's html.parser: it tolerates broken
markup and does not mistake text inside scripts or comments for tags.
"""

from __future__ import annotations

import logging
import urllib.parse
from dataclasses import dataclass, field
from html.parser import HTMLParser

logger = logging.getLogger(__name__)

# Markup beyond this point is ignored, to bound the time spent on hostile pages.
MAX_PARSED_CHARS = 1_000_000

# Tags that load, embed, or submit to another URL, and the attribute holding it.
_RESOURCE_ATTRIBUTES: dict[str, str] = {
    "audio": "src",
    "embed": "src",
    "form": "action",
    "frame": "src",
    "iframe": "src",
    "img": "src",
    "input": "src",
    "object": "data",
    "script": "src",
    "source": "src",
    "track": "src",
    "video": "src",
}

# <link> relations that point at another page, and those that load a resource.
_PAGE_RELATIONS = frozenset({"alternate", "canonical", "next", "prev"})
_RESOURCE_RELATIONS = frozenset(
    {"apple-touch-icon", "icon", "manifest", "modulepreload", "preload", "stylesheet"}
)


@dataclass(frozen=True)
class PageResource:
    """A URL that the browser loads, embeds, or submits to on behalf of the page."""

    kind: str
    """The tag name, or "stylesheet" for <link rel="stylesheet">."""
    url: str
    has_integrity: bool = False


@dataclass
class HtmlPage:
    """The parts of an HTML document that the scanner is interested in."""

    base_href: str | None = None
    links: list[str] = field(default_factory=list)
    resources: list[PageResource] = field(default_factory=list)
    meta_policies: list[str] = field(default_factory=list)
    """Content-Security-Policies declared in <meta> tags."""
    referrer_policies: list[str] = field(default_factory=list)
    """Contents of <meta name="referrer"> tags. The last valid one applies."""

    @property
    def has_meta_csp(self) -> bool:
        return bool(self.meta_policies)

    def base_url(self, page_url: str) -> str:
        """Return the URL that relative URLs on a page served from page_url resolve against."""
        try:
            return urllib.parse.urljoin(page_url, self.base_href or "")
        except ValueError:
            return page_url

    def merged_with(self, rendered: HtmlPage) -> HtmlPage:
        """
        Return this page with the links and resources that its scripts added.

        What the server sent is kept, because scripts can also remove elements.
        """
        return HtmlPage(
            base_href=self.base_href or rendered.base_href,
            links=list(dict.fromkeys([*self.links, *rendered.links])),
            resources=list(dict.fromkeys([*self.resources, *rendered.resources])),
            meta_policies=list(dict.fromkeys([*self.meta_policies, *rendered.meta_policies])),
            referrer_policies=[*self.referrer_policies, *rendered.referrer_policies],
        )


class _PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.page = HtmlPage()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in _RESOURCE_ATTRIBUTES:
            attributes = dict(attrs)
            self._add_resource(tag, attributes.get(_RESOURCE_ATTRIBUTES[tag]), attributes)
        elif tag in ("a", "area"):
            self._add_link(dict(attrs).get("href"))
        elif tag == "link":
            attributes = dict(attrs)
            relations = set((attributes.get("rel") or "").lower().split())
            if relations & _RESOURCE_RELATIONS:
                kind = "stylesheet" if "stylesheet" in relations else tag
                self._add_resource(kind, attributes.get("href"), attributes)
            elif relations & _PAGE_RELATIONS:
                self._add_link(attributes.get("href"))
        elif tag == "base" and self.page.base_href is None:
            self.page.base_href = dict(attrs).get("href")
        elif tag == "meta":
            attributes = dict(attrs)
            http_equiv = attributes.get("http-equiv") or ""
            if http_equiv.strip().lower() == "content-security-policy":
                self.page.meta_policies.append(attributes.get("content") or "")
            elif (attributes.get("name") or "").lower() == "referrer":
                self.page.referrer_policies.append(attributes.get("content") or "")

    def _add_link(self, href: str | None) -> None:
        href = (href or "").strip()
        if href and not href.startswith("#"):
            self.page.links.append(href)

    def _add_resource(self, kind: str, url: str | None, attributes: dict[str, str | None]) -> None:
        url = (url or "").strip()
        if url:
            has_integrity = bool((attributes.get("integrity") or "").strip())
            self.page.resources.append(PageResource(kind, url, has_integrity))


def parse_html(html: str) -> HtmlPage:
    """Parse an HTML document. Never raises: broken markup yields a partial page."""
    parser = _PageParser()
    try:
        parser.feed(html[:MAX_PARSED_CHARS])
    except Exception as exc:
        # html.parser raises on a few malformed declarations. What was collected
        # up to that point is still useful.
        logger.debug("HTML parsing stopped early: %s", exc)
    return parser.page
