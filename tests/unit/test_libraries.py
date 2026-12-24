"""Tests for the check for vulnerable JavaScript libraries."""

from __future__ import annotations

import pytest

from zelythion.checks.libraries import VulnerableLibraryCheck
from zelythion.http_client import HttpResponse
from zelythion.models import Finding


def _check(*urls: str) -> list[Finding]:
    html = "".join(f'<script src="{url}"></script>' for url in urls)
    headers = {"content-type": "text/html"}
    response = HttpResponse(
        url="https://example.com/", status_code=200, headers=headers, body=html.encode()
    )
    return VulnerableLibraryCheck().run(response)


@pytest.mark.parametrize(
    ("url", "library"),
    [
        ("/js/jquery-3.4.1.min.js", "jQuery 3.4.1"),
        ("jquery-1.4.js?x=1", "jQuery 1.4"),
        ("https://code.jquery.com/jquery-3.0.0-beta1.js", "jQuery 3.0.0-beta1"),
        ("https://code.jquery.com/ui/1.12.1/jquery-ui.min.js", "jQuery UI 1.12.1"),
        ("https://cdnjs.cloudflare.com/ajax/libs/jquery/3.4.1/jquery.slim.min.js", "jQuery 3.4.1"),
        ("https://ajax.googleapis.com/ajax/libs/angularjs/1.8.2/angular.min.js", "AngularJS 1.8.2"),
        ("//maxcdn.bootstrapcdn.com/bootstrap/3.3.7/js/bootstrap.min.js", "Bootstrap 3.3.7"),
        ("https://cdn.jsdelivr.net/npm/bootstrap@4.1.0/dist/js/bootstrap.js", "Bootstrap 4.1.0"),
        ("https://unpkg.com/jquery@3.4.1", "jQuery 3.4.1"),
        ("https://unpkg.com/lodash%404.17.20/lodash.js", "Lodash 4.17.20"),
        (
            "https://cdn.datatables.net/1.10.20/js/x.js,/datatables/1.10.20/jquery.dataTables.js",
            "DataTables 1.10.20",
        ),
        ("https://code.angularjs.org/1.7.2/angular.min.js", "AngularJS 1.7.2"),
        ("https://cdn.datatables.net/1.10.20/js/jquery.dataTables.min.js", "DataTables 1.10.20"),
        ("https://cdn.datatables.net/v/dt/dt-1.10.20/datatables.min.js", "DataTables 1.10.20"),
        ("https://vjs.zencdn.net/7.8.4/video.min.js", "Video.js 7.8.4"),
        ("https://ajax.aspnetcdn.com/ajax/jquery.ui/1.12.1/jquery-ui.min.js", "jQuery UI 1.12.1"),
        ("https://cdn.jsdelivr.net/npm/jquery-ui-dist@1.12.1/jquery-ui.js", "jQuery UI 1.12.1"),
        ("https://cdn.jsdelivr.net/npm/lodash@4.17.20/+esm", "Lodash 4.17.20"),
        ("/js/jquery-ui-1.8.16.custom.min.js", "jQuery UI 1.8.16"),
        ("/js/jquery-3.4.1.min.220afd743d.js", "jQuery 3.4.1"),
        ("/js/jquery-3.4.1\n.min.js", "jQuery 3.4.1"),
        ("/wp-includes/js/jquery/jquery.js?ver=1.12.4", "jQuery 1.12.4"),
        ("/wp-includes/js/jquery/jquery.js?ver=1.12.4-wp", "jQuery 1.12.4-wp"),
    ],
)
def test_vulnerable(url: str, library: str) -> None:
    (finding,) = _check(url)
    assert finding.affected_component == f"JavaScript library: {library}"


@pytest.mark.parametrize(
    "url",
    [
        "/js/jquery-3.5.0.min.js",
        "/js/jquery.min.js",
        "/js/jquery.min.js?ver=1.0.0",  # Often the version of the site.
        "/wp-includes/js/jquery/jquery.min.js?ver=6.7",
        "/1.2.0/jquery.min.js",
        "/js/jquery.cookie-1.4.1.min.js",
        "/js/jquery-1.4.1.cookie.js",
        "/js/myjquery-1.4.1.js",
        "/ajax/libs/jquery/1.4.1/plugin.js",
        "https://cdn.jsdelivr.net/npm/jquery@3/dist/jquery.js",
        "https://unpkg.com/bootstrap@5.3.0/dist/js/bootstrap.bundle.min.js",
        "https://unpkg.com/@scope/jquery-plugin@1.0.0/x.js",
        "https://unpkg.com/@scope/ui@1.0.0/index.js",
        "https://unpkg.com/ui@0.2.4/index.js",
        "https://cdn.jsdelivr.net/npm/@types/jquery@3.3.0/index.js",
        "https://cdn.jsdelivr.net/gh/someone/bootstrap@1.0.0/bootstrap.js",
        "https://cdn.jsdelivr.net/npm/lodash@4.17.20/debounce.js",
        "/ajax/libs/lodash.js/4.17.20/lodash.core.min.js",
        "/ajax/libs/handlebars.js/4.7.8/handlebars.runtime.min.js",
        "/assets/video-1.2.0.js",
        "https://[broken/jquery-1.4.1.js",
        "/" + "a" * 3000 + "/jquery-1.4.1.js",
    ],
)
def test_nothing_to_report(url: str) -> None:
    assert _check(url) == []


def test_only_advisories_of_the_version() -> None:
    (finding,) = _check("/jquery-3.4.1.js")
    assert "affected by CVE-2020-11023, CVE-2020-11022." in finding.description
    assert finding.evidence.expected_value == "jQuery 3.5.0 or later"
    (finding,) = _check("/jquery-1.12.2.js")  # Has the fix that 1.12.3 took back.
    assert "CVE-2015-9251" not in finding.description


@pytest.mark.parametrize("url", ["/angular-1.8.3.js", "/bootstrap-3.4.1.js"])
def test_libraries_without_a_fix(url: str) -> None:
    (finding,) = _check(url)
    assert "no longer maintained" in finding.remediation


def test_recommended_version_is_not_affected() -> None:
    (finding,) = _check("/lodash-4.17.20.js")
    assert finding.evidence.expected_value == "Lodash 4.18.1 or later"
    assert "CVE-2026-2950" not in finding.description


def test_wordpress() -> None:
    old, patched = _check(
        "/wp-includes/js/jquery/jquery.js?ver=1.12.4",
        "/wp-includes/js/jquery/jquery.js?ver=1.12.4-wp",
    )
    assert "CVE-2019-11358" in old.description
    assert "CVE-2019-11358" not in patched.description
    assert "Update WordPress" in patched.remediation


def test_combined_and_repeated_scripts() -> None:
    combined = "https://cdn.jsdelivr.net/combine/npm/jquery@3.4.1,npm/bootstrap@4.3.0"
    components = [finding.affected_component for finding in _check(combined, "/jquery-3.4.1.js")]
    assert components == ["JavaScript library: jQuery 3.4.1", "JavaScript library: Bootstrap 4.3.0"]


def test_hostile_pages_are_limited() -> None:
    assert len(_check(*(f"/jquery-1.0.{number}.js" for number in range(100)))) == 20


def test_stylesheets_do_not_count() -> None:
    page = b'<link rel="stylesheet" href="/npm/bootstrap@3.3.7/dist/css/bootstrap.css">'
    response = HttpResponse("https://example.com/", 200, {"content-type": "text/html"}, page)
    assert VulnerableLibraryCheck().run(response) == []
