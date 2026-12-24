"""Tests for the password form check. The expected results are what Chromium does."""

from __future__ import annotations

import pytest

from zelythion.checks.forms import PasswordFormCheck
from zelythion.http_client import HttpResponse
from zelythion.models import Confidence, Finding, Severity

FIELD = '<input type="password" name="p">'
UPGRADE = '<meta http-equiv="Content-Security-Policy" content="upgrade-insecure-requests">'


def _check(
    html: str, url: str = "https://example.com/dir/page?x=1", hsts: str = ""
) -> list[Finding]:
    headers = {"content-type": "text/html", "strict-transport-security": hsts}
    response = HttpResponse(url=url, status_code=200, headers=headers, body=html.encode())
    return PasswordFormCheck().run(response)


@pytest.mark.parametrize(
    ("html", "confidence", "target"),
    [
        (f'<form method="GET" action="/l?a=1#f">{FIELD}</form>', "probable", "/l"),
        (f'<form method="unknown">{FIELD}</form>', "probable", None),
        (f"<form>{FIELD}</form>", "tentative", None),
        (f"<form>{FIELD}", "tentative", None),
        (f'<base href="/b/"><form action="l">{FIELD}</form>', "tentative", "/b/l"),
        (f'<base href="/b/"><form>{FIELD}</form>', "tentative", None),
        (f"<form><form method=post>{FIELD}</form>", "tentative", None),
        (f'<form id="f"></form>{FIELD[:-1]} form="f">', "tentative", None),
        (f"<div><template shadowrootmode=open><form>{FIELD}</form></template>", "tentative", None),
        (f"<form><template><form></template>{FIELD}</form>", "tentative", None),
        (f"<form>{FIELD}</form><form method=get>{FIELD}</form>", "probable", None),
    ],
)
def test_password_in_url(html: str, confidence: str, target: str | None) -> None:
    (finding,) = _check(html)
    assert finding.confidence == Confidence(confidence)
    assert finding.severity == Severity.medium
    where = f"https://example.com{target}" if target else "form without an action"
    assert finding.affected_component == f"Password in URL: {where}"


@pytest.mark.parametrize(
    "html",
    [
        f'<form method="post">{FIELD}</form>',
        f'<form method="dialog">{FIELD}</form>',
        '<form><input name="user"></form>',
        '<form><input type="password"></form>',  # Fields without a name are not sent.
        '<form><input type="password" name="p" disabled></form>',
        f"<form></form>{FIELD}",
        f"<template><form>{FIELD}</form></template>",
        f"<template><template shadowrootmode=open><form>{FIELD}</form></template></template>",
        f"<form><div><template shadowrootmode=open>{FIELD}</template></div></form>",
        f'<form>{FIELD[:-1]} form="other"></form>',
        f"<form>{FIELD[:-1]} form></form>",
        f'<form action="javascript:void 0">{FIELD}</form>',
        f'<form action="http://[broken">{FIELD}</form>',
    ],
)
def test_nothing_to_report(html: str) -> None:
    assert _check(html) == []


@pytest.mark.parametrize(
    ("html", "reported"),
    [
        (f'<form method="post" action="http://other.example/l">{FIELD}</form>', True),
        (f'<base href="http://o.example/"><form method="post" action="l">{FIELD}</form>', True),
        (f'<form method="post" action="//other.example/l">{FIELD}</form>', False),
        (f'{UPGRADE}<form method="post" action="http://example.com/l">{FIELD}</form>', False),
    ],
)
def test_password_sent_unencrypted(html: str, reported: bool) -> None:
    findings = _check(html)
    assert [finding.severity for finding in findings] == [Severity.high] * reported


@pytest.mark.parametrize(
    ("page", "action", "hsts", "reported"),
    [
        ("https://example.com/", "http://example.com/l", "max-age=600", False),
        ("https://example.com/", "http://example.com/l", "max-age=0", True),
        ("https://example.com/", "http://other.example/l", "max-age=600", True),
        ("https://192.0.2.1/", "http://192.0.2.1/l", "max-age=600", True),
    ],
)
def test_hsts(page: str, action: str, hsts: str, reported: bool) -> None:
    html = f'<form method="post" action="{action}">{FIELD}</form>'
    assert bool(_check(html, page, hsts)) == reported


def test_both_problems_at_once() -> None:
    findings = _check(f'<form action="http://example.com/l">{FIELD}</form>')
    assert len({finding.affected_component for finding in findings}) == 2


def test_hostile_pages_are_limited() -> None:
    forms = "".join(f"<form action='{i}'>{FIELD}</form>" for i in range(4000))
    findings = _check(f"<base href='/{'a' * 400_000}/'>{forms}")
    assert len(findings) == 20
    assert findings[0].affected_component == "Password in URL: https://example.com/dir/0"


def test_http_pages_are_left_to_the_transport_checks() -> None:
    assert _check(f"<form method=post>{FIELD}</form>", url="http://example.com/") == []


def test_forms_added_by_scripts() -> None:
    from zelythion.page import parse_html

    static = parse_html(f"<form method=post>{FIELD}</form>")
    merged = static.merged_with(parse_html(f"<form method=get>{FIELD}</form>"))
    assert [form.method for form in merged.password_forms] == ["post", "get"]
