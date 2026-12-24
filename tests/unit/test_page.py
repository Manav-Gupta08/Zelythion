"""
Unit tests for the HTML page model.
"""

from __future__ import annotations

import pytest

from zelythion.page import PageResource, parse_html


class TestParseHtml:
    def test_collects_links_in_order(self) -> None:
        page = parse_html('<a href="/a">A</a><area href="/b"><link rel="next" href="/c">')
        assert page.links == ["/a", "/b", "/c"]

    def test_collects_resources(self) -> None:
        page = parse_html(
            '<script src="/a.js" integrity="sha384-x"></script>'
            '<link rel="stylesheet preload" href="/a.css">'
            '<link rel="icon" href="/i.png">'
            '<form action="/submit"></form>'
            '<object data="/o.swf"></object>'
        )
        assert page.resources == [
            PageResource("script", "/a.js", has_integrity=True),
            PageResource("stylesheet", "/a.css"),
            PageResource("link", "/i.png"),
            PageResource("form", "/submit"),
            PageResource("object", "/o.swf"),
        ]

    def test_plain_link_is_not_a_resource(self) -> None:
        assert parse_html('<a href="http://other.example/">x</a>').resources == []

    def test_markup_inside_scripts_and_comments_ignored(self) -> None:
        page = parse_html(
            "<script>var s = '<a href=\"/js\">';</script><!-- <a href='/comment'> --><a href=/ok>"
        )
        assert page.links == ["/ok"]

    def test_detects_meta_csp(self) -> None:
        html = '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'">'
        assert parse_html(html).has_meta_csp
        assert not parse_html('<meta name="description" content="x">').has_meta_csp

    def test_collects_referrer_policies_in_order(self) -> None:
        page = parse_html('<meta name="referrer" content="origin"><meta name="REFERRER">')
        assert page.referrer_policies == ["origin", ""]

    def test_uses_first_base_href(self) -> None:
        assert parse_html('<base href="/one/"><base href="/two/">').base_href == "/one/"

    @pytest.mark.parametrize(
        ("href", "expected"),
        [
            ("/x?a=1&copy=2&section=3&region=4", "/x?a=1&copy=2&section=3&region=4"),
            ("/x?a=1&amp;copy=2&amp;section=3", "/x?a=1&copy=2&section=3"),
            ("/x?a=1&unknown;&b", "/x?a=1&unknown;&b"),
            ("/&copy;/&copy", "/\u00a9/\u00a9"),
            ("/&#x61;&#98;", "/ab"),
            ("/x?&", "/x?&"),
        ],
    )
    def test_ampersands_in_urls_are_read_like_in_browsers(self, href: str, expected: str) -> None:
        assert parse_html(f'<a href="{href}">').links == [expected]

    def test_first_of_repeated_attributes_counts(self) -> None:
        assert parse_html('<a href="/a" href="/b">').links == ["/a"]

    def test_links_in_svg_images(self) -> None:
        assert parse_html('<svg><a xlink:href="/a"></a></svg>').links == ["/a"]

    def test_images_with_several_sources(self) -> None:
        page = parse_html(
            '<img src="/1.png" srcset="/2.png 1x, /3,x.png 2x,\n/4.png">'
            '<video poster="/5.png"></video><picture><source srcset="/6.png, "></picture>'
        )
        urls = [resource.url for resource in page.resources]
        assert urls == ["/1.png", "/2.png", "/3,x.png", "/4.png", "/5.png", "/6.png"]

    def test_attributes_without_values_tolerated(self) -> None:
        page = parse_html("<a href><script src><link rel href><base href><meta http-equiv>")
        assert page.links == []
        assert page.resources == []

    def test_merging_adds_what_scripts_created_and_keeps_what_they_removed(self) -> None:
        served = parse_html('<a href="/a"></a><script src="/a.js"></script>')
        csp = '<meta http-equiv="Content-Security-Policy" content="x">'
        rendered = parse_html(
            f'<base href="/b/">{csp}<a href="/c"></a><script src="/a.js"></script>'
        )
        page = served.merged_with(rendered)
        assert page.links == ["/a", "/c"]
        assert page.resources == [PageResource("script", "/a.js")]
        assert page.base_href == "/b/"
        assert page.has_meta_csp

    def test_malformed_declaration_keeps_earlier_results(self) -> None:
        assert parse_html('<a href="/a"><![<![').links == ["/a"]
