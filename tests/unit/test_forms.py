"""Tests for the password form check. The expected results are what Chromium does."""

from __future__ import annotations

import pytest

from zelythion.checks.forms import PasswordFormCheck
from zelythion.http_client import HttpResponse
from zelythion.models import Confidence, Finding, Severity

FIELD = '<input type="password" name="p">'
UPGRADE = '<meta http-equiv="Content-Security-Policy" content="upgrade-insecure-requests">'


def _check(html: str, url: str = "https://example.com/dir/page?x=1") -> list[Finding]:
    headers = {"content-type": "text/html"}
    response = HttpResponse(url=url, status_code=200, headers=headers, body=html.encode())
    return PasswordFormCheck().run(response)


@pytest.mark.parametrize(
    ("html", "confidence", "target"),
    [
        (f'<form method="GET" action="/l?a=1#f">{FIELD}</form>', "probable", "/l"),
        (f'<form method="unknown">{FIELD}</form>', "probable", "/dir/page"),
        (f"<form>{FIELD}</form>", "tentative", "/dir/page"),
        (f"<form>{FIELD}", "tentative", "/dir/page"),
        (f'<base href="/b/"><form action="l">{FIELD}</form>', "tentative", "/b/l"),
        (f'<base href="/b/"><form>{FIELD}</form>', "tentative", "/dir/page"),
        (f"<form><form method=post>{FIELD}</form>", "tentative", "/dir/page"),
        (f'<form id="f"></form>{FIELD[:-1]} form="f">', "tentative", "/dir/page"),
        (f"<form>{FIELD}</form><form method=get>{FIELD}</form>", "probable", "/dir/page"),
    ],
)
def test_password_in_url(html: str, confidence: str, target: str) -> None:
    (finding,) = _check(html)
    assert finding.confidence == Confidence(confidence)
    assert finding.severity == Severity.medium
    assert finding.affected_component == f"Password form: https://example.com{target}"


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


def test_both_problems_at_once() -> None:
    assert len(_check(f'<form action="http://example.com/l">{FIELD}</form>')) == 2


def test_http_pages_are_left_to_the_transport_checks() -> None:
    assert _check(f"<form method=post>{FIELD}</form>", url="http://example.com/") == []


def test_forms_added_by_scripts() -> None:
    from zelythion.page import parse_html

    static = parse_html(f"<form method=post>{FIELD}</form>")
    merged = static.merged_with(parse_html(f"<form method=get>{FIELD}</form>"))
    assert [form.method for form in merged.password_forms] == ["post", "get"]
