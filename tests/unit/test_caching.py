"""Tests for the check for session cookies in cacheable responses."""

from __future__ import annotations

from collections.abc import Callable

import httpx
import pytest

from zelythion.checks.caching import CachedSessionCookieCheck
from zelythion.config import ScanConfig
from zelythion.http_client import HttpResponse, SetCookie
from zelythion.models import Finding
from zelythion.orchestrator import ScanOrchestrator

URL = "https://example.com/"
SESSION = "sid=[REDACTED]; HttpOnly"


def _check(
    cache_control: str, *cookies: str, authorization: bool = False, **headers: str
) -> list[Finding]:
    response = HttpResponse(URL, 200, {"cache-control": cache_control, **headers}, b"")
    response.own_cookies = [SetCookie(URL, cookie) for cookie in cookies]
    response.with_authorization = authorization
    return CachedSessionCookieCheck().run(response)


@pytest.mark.parametrize(
    ("cache_control", "reported"),
    [
        ("public, max-age=600", True),
        ("max-age=600", True),
        ("MAX-AGE=600", True),
        ('max-age="600"', True),
        ("max-age=0, s-maxage=60", True),
        ("max-age=" + "9" * 5000, True),
        ('foo="a, private", max-age=600', True),
        ("", False),
        ("public", False),
        ("public, max-age=0", False),
        ("max-age=600, s-maxage=0", False),
        ("max-age=-1", False),
        ("max-age=abc", False),
        ("private, max-age=600", False),
        ("max-age=600, no-store", False),
        ("no-cache, max-age=600", False),
        ('private="set-cookie", max-age=600', False),
    ],
)
def test_cache_control(cache_control: str, reported: bool) -> None:
    assert len(_check(cache_control, SESSION)) == reported


@pytest.mark.parametrize(
    ("cookie", "reported"),
    [
        ("anything=[REDACTED]; HttpOnly", True),
        ("PHPSESSID=[REDACTED]", True),
        ("csrftoken=[REDACTED]", True),
        ("connect.sid=[REDACTED]", True),
        ("SSID=[REDACTED]", True),
        ("wordpress_logged_in_1=[REDACTED]", True),
        ("authorization=[REDACTED]", True),
        ("author=[REDACTED]", False),
        ("visitor_id=[REDACTED]", False),
        ("lang=[REDACTED]", False),
        ("grid=[REDACTED]", False),
        ("__cf_bm=[REDACTED]; HttpOnly", False),
        ("ARRAffinity=[REDACTED]; HttpOnly", False),
        ("sid=[REDACTED]; HttpOnly; Max-Age=0", False),
    ],
)
def test_cookies(cookie: str, reported: bool) -> None:
    assert len(_check("max-age=600", cookie)) == reported


def test_each_cookie_once() -> None:
    findings = _check("max-age=600", SESSION, SESSION, "token=[REDACTED]")
    components = [finding.affected_component for finding in findings]
    assert components == ["Cacheable cookie: sid", "Cacheable cookie: token"]


def test_cookie_that_is_deleted_again() -> None:
    assert _check("max-age=600", SESSION, "sid=; Max-Age=0") == []


@pytest.mark.parametrize(
    ("cache_control", "expires", "reported"),
    [
        ("public", "Thu, 01 Jan 2026 01:00:00 GMT", True),
        ("", "Thu, 01 Jan 2026 01:00:00 GMT", True),
        ("", "Thu, 01 Jan 2026 00:00:00 GMT", False),
        ("", "0", False),
        ("max-age=0", "Thu, 01 Jan 2026 01:00:00 GMT", False),
    ],
)
def test_expires(cache_control: str, expires: str, reported: bool) -> None:
    date = "Thu, 01 Jan 2026 00:00:00 GMT"
    assert len(_check(cache_control, SESSION, expires=expires, date=date)) == reported


def test_vary() -> None:
    assert _check("max-age=600", SESSION, vary="*") == []
    assert _check("max-age=600", SESSION, vary="Accept-Encoding")


def test_requests_with_authorization() -> None:
    assert _check("max-age=600", SESSION, authorization=True) == []
    assert _check("public, max-age=600", SESSION, authorization=True)


def _scan(handler: Callable[[httpx.Request], httpx.Response], **options: object) -> list[Finding]:
    target = "https://93.184.216.34/"
    config = ScanConfig.model_validate({"target": target, "requests_per_second": 50} | options)
    result = ScanOrchestrator(config, transport=httpx.MockTransport(handler)).run()
    return [finding for finding in result.findings if finding.check_id == "CCH-001"]


def test_redirect_to_the_same_page() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if "cookie" in request.headers:
            return httpx.Response(200, headers={"cache-control": "max-age=600"}, html="x")
        headers = {"location": "/", "set-cookie": "sid=1; HttpOnly", "cache-control": "no-store"}
        return httpx.Response(302, headers=headers)

    assert _scan(handler) == []


def test_different_lifetimes_are_one_finding() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        page = int(request.url.path.strip("/") or 0)
        headers = {"set-cookie": "sid=1; HttpOnly", "cache-control": f"max-age={600 - page}"}
        return httpx.Response(200, headers=headers, html=f"<a href=/{min(page + 1, 2)}>x</a>")

    (finding,) = _scan(handler)
    assert len(finding.additional_urls) == 2


def test_scan_with_an_authorization_header() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        headers = {"set-cookie": "sid=1; HttpOnly", "cache-control": "max-age=600"}
        return httpx.Response(200, headers=headers, html="x")

    assert _scan(handler)
    assert _scan(handler, auth_headers={"Authorization": "Bearer " + "a1b2" * 5}) == []
