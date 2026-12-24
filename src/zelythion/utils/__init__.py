"""
Zelythion sensitive-data redaction utilities.

This module is the single source of truth for what counts as sensitive. The
finding models, the HTTP client, and the report generators all use it, so
credentials and session tokens never reach evidence, log output, or reports.

Redaction is one-way: values are replaced with a marker and cannot be
recovered. This is intentional, because evidence must never contain secrets.
"""

from __future__ import annotations

import re
import urllib.parse
from collections.abc import Mapping

__all__ = [
    "REDACTED_MARKER",
    "SENSITIVE_QUERY_PARAMS",
    "SENSITIVE_REQUEST_HEADERS",
    "SENSITIVE_RESPONSE_HEADERS",
    "URL_REDACTED_MARKER",
    "display_url",
    "is_sensitive_header",
    "redact_headers",
    "redact_set_cookie",
    "redact_text",
    "redact_url_query_params",
    "safe_excerpt",
    "truncate",
]

REDACTED_MARKER = "[REDACTED]"

# Marker used inside URLs, where square brackets are not valid characters.
URL_REDACTED_MARKER = "REDACTED"

SENSITIVE_REQUEST_HEADERS: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "x-api-key",
        "x-auth-token",
        "x-access-token",
        "x-csrf-token",
        "private-token",
        "api-key",
        "token",
        "secret",
    }
)

SENSITIVE_RESPONSE_HEADERS: frozenset[str] = frozenset(
    {
        "set-cookie",
        "www-authenticate",
        "proxy-authenticate",
    }
)

_SENSITIVE_HEADERS = SENSITIVE_REQUEST_HEADERS | SENSITIVE_RESPONSE_HEADERS

# Query parameter names whose values must be redacted in URLs.
SENSITIVE_QUERY_PARAMS: frozenset[str] = frozenset(
    {
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "jwt",
        "api_key",
        "apikey",
        "api-key",
        "secret",
        "password",
        "passwd",
        "pwd",
        "auth",
        "authorization",
        "key",
        "session",
        "sessionid",
        "jsessionid",
        "phpsessid",
        "session_id",
        "sid",
        "csrf",
        "csrftoken",
        "_token",
        "nonce",
        "sig",
        "signature",
        "client_secret",
        "x-amz-credential",
        "x-amz-security-token",
        "x-amz-signature",
    }
)

# In a bare URL a parameter value runs to the next "&"; in free text it also
# ends at whitespace, quotes, or angle brackets.
_URL_PARAM_RE = re.compile(r"([?&#;])([^=&#;?]+)=([^&#;]*)")
_TEXT_PARAM_RE = re.compile(r"([?&#;])([^=&#;?\s\"'<>]+)=([^&#;\s\"'<>]*)")
_URL_USERINFO_RE = re.compile(r"(https?://)[^/?#@\s]+@", re.IGNORECASE)

# Patterns that match common secret-like values, with their replacements. Key
# names are kept so that a reader can still tell what was redacted.
_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----.*?"
            r"(?:-----END [A-Z ]{0,40}PRIVATE KEY-----|\Z)",
            re.DOTALL,
        ),
        REDACTED_MARKER,
    ),
    (re.compile(r"\bBearer\s+[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE), f"Bearer {REDACTED_MARKER}"),
    (re.compile(r"\beyJ[\w-]+\.[\w-]+(?:\.[\w-]*)?"), REDACTED_MARKER),
    (re.compile(r"\b(?:AKIA|ASIA|AROA)[A-Z0-9]{16}\b"), REDACTED_MARKER),
    (
        re.compile(
            r"(password|passwd|secret|token|api[_\-]?key)(\s*[=:]\s*)(?!\[?REDACTED)"
            r"[\"']?[^\s\"'&<>;]{6,}[\"']?",
            re.IGNORECASE,
        ),
        rf"\1\2{REDACTED_MARKER}",
    ),
    (_URL_USERINFO_RE, rf"\1{REDACTED_MARKER}@"),
)

# Control characters except tab, newline, and carriage return. ESC is included:
# target-controlled text must not be able to drive the operator's terminal.
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")


def is_sensitive_header(name: str) -> bool:
    """Return True if values of this request or response header must be redacted."""
    return name.lower() in _SENSITIVE_HEADERS


def redact_headers(headers: Mapping[str, str]) -> dict[str, str]:
    """
    Return a copy of the headers with sensitive values replaced.

    Header names are preserved (lowercased) so that their presence or absence
    is still observable in evidence. Other values are kept, minus any secrets
    they contain (a Location header may carry a token in its query string).
    """
    return {
        name.lower(): REDACTED_MARKER if is_sensitive_header(name) else redact_text(value)
        for name, value in headers.items()
    }


def _redact_param(match: re.Match[str]) -> str:
    delimiter, name, _value = match.groups()
    if urllib.parse.unquote_plus(name).strip().lower() in SENSITIVE_QUERY_PARAMS:
        return f"{delimiter}{name}={URL_REDACTED_MARKER}"
    return match.group(0)


def redact_url_query_params(url: str) -> str:
    """
    Redact sensitive query parameter values and any embedded credentials.

    Everything else in the URL is left exactly as it was.

    Example:
        Input:  https://example.com/login?token=abc123&page=1
        Output: https://example.com/login?token=REDACTED&page=1
    """
    return _URL_PARAM_RE.sub(_redact_param, _URL_USERINFO_RE.sub(r"\1", url))


def redact_text(text: str) -> str:
    """Redact secrets in free text and strip non-printable control characters."""
    text = _TEXT_PARAM_RE.sub(_redact_param, text)
    for pattern, replacement in _SECRET_PATTERNS:
        text = pattern.sub(replacement, text)
    return _CONTROL_CHARS_RE.sub("", text)


def truncate(text: str, max_length: int) -> str:
    """Shorten text to at most max_length characters, marking the cut with an ellipsis."""
    return text if len(text) <= max_length else text[: max_length - 1] + "…"


def display_url(url: str) -> str:
    """Return a quoted, redacted, and shortened URL for log and error messages."""
    return repr(truncate(redact_url_query_params(url), 200))


def safe_excerpt(text: str, max_length: int = 2048) -> str:
    """
    Redact text and shorten it to max_length characters for use as evidence.

    Redaction covers a margin beyond max_length before the final cut, because
    truncating first could leave half a secret that no pattern recognises.
    """
    return truncate(redact_text(text[: max_length * 2]), max_length)


def redact_set_cookie(header: str) -> str:
    """
    Replace the cookie value in a Set-Cookie header, keeping name and attributes.

    Example:
        Input:  sid=abc123; Path=/; HttpOnly
        Output: sid=[REDACTED]; Path=/; HttpOnly
    """
    pair, separator, attributes = header.partition(";")
    name, equals, value = pair.partition("=")
    if not equals:
        # A nameless cookie: the whole pair is the value.
        name, value = "", pair
    if value.strip():
        value = REDACTED_MARKER
    return f"{name.strip()}={value.strip()}{separator}{attributes}"
