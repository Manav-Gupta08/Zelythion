"""
Zelythion HTML page model.

A page is parsed once, and the crawler and every body-based check share the
result. The parser is the standard library's html.parser: it tolerates broken
markup and does not mistake text inside scripts or comments for tags.
"""

from __future__ import annotations

import logging
import re
import urllib.parse
from dataclasses import dataclass, field
from html.entities import html5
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


_NAMED_ENTITY_RE = re.compile(r"&([A-Za-z][A-Za-z0-9]*+)([;=]?)")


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
        attributes = dict(reversed(attrs))  # The first of several equal names counts.
        if tag in _RESOURCE_ATTRIBUTES:
            self._add_resource(tag, attributes.get(_RESOURCE_ATTRIBUTES[tag]), attributes)
            if tag in ("img", "source"):
                for url in _srcset_urls(attributes.get("srcset") or ""):
                    self._add_resource(tag, url, attributes)
            elif tag == "video":
                self._add_resource(tag, attributes.get("poster"), attributes)
        elif tag in ("a", "area"):
            self._add_link(attributes.get("href") or attributes.get("xlink:href"))
        elif tag == "link":
            relations = set((attributes.get("rel") or "").lower().split())
            if relations & _RESOURCE_RELATIONS:
                kind = "stylesheet" if "stylesheet" in relations else tag
                self._add_resource(kind, attributes.get("href"), attributes)
            elif relations & _PAGE_RELATIONS:
                self._add_link(attributes.get("href"))
        elif tag == "base" and self.page.base_href is None:
            self.page.base_href = attributes.get("href")
        elif tag == "meta":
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


def _srcset_urls(srcset: str) -> list[str]:
    """Return the URLs in a srcset attribute, such as "small.png 1x, large.png 2x"."""
    urls = []
    expects_url = True
    for part in srcset.split():
        if expects_url:
            urls.append(part.strip(","))
        expects_url = part.endswith(",")
    return urls


def _protect_ampersands(html: str) -> str:
    """
    Escape ampersands that browsers do not treat as the start of an entity.

    HTML allows some entities without a semicolon, so html.parser reads "&copy=1" and
    "&section=1" in a URL as "©=1" and "§ion=1". In attributes, browsers do that only
    if the name ends there.
    """

    def replace(match: re.Match[str]) -> str:
        name, end = match.groups()
        is_entity = f"{name};" in html5 if end == ";" else name in html5 and end != "="
        return match.group() if is_entity else f"&amp;{name}{end}"

    return _NAMED_ENTITY_RE.sub(replace, html)


def parse_html(html: str) -> HtmlPage:
    """Parse an HTML document. Never raises: broken markup yields a partial page."""
    parser = _PageParser()
    try:
        parser.feed(_protect_ampersands(html[:MAX_PARSED_CHARS]))
    except Exception as exc:
        # html.parser raises on a few malformed declarations. What was collected
        # up to that point is still useful.
        logger.debug("HTML parsing stopped early: %s", exc)
    return parser.page
