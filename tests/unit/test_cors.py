"""Tests for the CORS check."""

from __future__ import annotations

import pytest

from zelythion.checks.cors import UntrustedOriginCheck
from zelythion.http_client import HttpResponse


@pytest.mark.parametrize(
    ("origin", "credentials", "url", "status", "reported"),
    [
        ("null", "true", "https://example.com/", 200, True),
        ("null", "true", "http://example.com/", 200, True),
        ("http://app.example.com", "true", "https://example.com/", 200, True),
        ("http://app.example.com:8080", "true", "https://example.com/", 200, True),
        ("http://app.example.com", "true", "http://example.com/", 200, False),
        ("https://app.example.com", "true", "https://example.com/", 200, False),
        # Browsers do not accept any of these.
        ("*", "true", "https://example.com/", 200, False),
        ("null", "True", "https://example.com/", 200, False),
        ("null", "", "https://example.com/", 200, False),
        ("NULL", "true", "https://example.com/", 200, False),
        ("null, null", "true", "https://example.com/", 200, False),
        ("http://app.example.com/", "true", "https://example.com/", 200, False),
        ("HTTP://app.example.com", "true", "https://example.com/", 200, False),
        ("http://*.example.com", "true", "https://example.com/", 200, False),
        ("http://app.example.com:80", "true", "https://example.com/", 200, False),
        # Only programs on the computer of the visitor can use these.
        ("http://localhost:3000", "true", "https://example.com/", 200, False),
        ("http://app.localhost", "true", "https://example.com/", 200, False),
        ("http://127.0.0.1", "true", "https://example.com/", 200, False),
        ("http://localhost.example.com", "true", "https://example.com/", 200, True),
        ("", "true", "https://example.com/", 200, False),
        ("null", "true", "https://example.com/", 404, False),
    ],
)
def test_untrusted_origin(
    origin: str, credentials: str, url: str, status: int, reported: bool
) -> None:
    headers = {
        "content-type": "application/json",
        "access-control-allow-origin": origin,
        "access-control-allow-credentials": credentials,
    }
    findings = UntrustedOriginCheck().run(HttpResponse(url, status, headers, b"{}"))
    assert len(findings) == reported
    # A baseline tells findings apart by their component.
    assert all(origin in (f.affected_component or "") for f in findings)
