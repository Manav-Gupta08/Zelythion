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
    "SECRET_FORMATS",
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

# A token begins after a character that is not part of a word, or after an escaped one, as in
# JSON (\n, ") and URLs (%3D).
_START = r"(?:(?<![A-Za-z0-9])|(?<=\\[nrt])|(?<=\\u00[0-9a-fA-F]{2})|(?<=%[0-9a-fA-F]{2}))"
_QUOTE = r"(?:\\{0,3}[\"']|&(?:quot|#3[49]);|\\u0022)?"
_SLASH = r"\\{0,3}/"

# Secrets that can be told by their format alone. SEC-001 reports them, and like all others
# they are removed from evidence. Repetition is bounded, or cannot be entered twice.
SECRET_FORMATS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (kind, re.compile(pattern))
    for kind, pattern in (
        (
            "private key",
            r"-----BEGIN (?:[A-Z]{2,10} )?PRIVATE KEY(?: BLOCK)?-----"
            r"(?:\s|\\{1,4}[rn]|<br ?/?>|[\"'+]){1,40}"
            rf"(?P<secret>(?:[A-Za-z0-9+=]|{_SLASH}){{40}}"
            r"(?:[A-Za-z0-9+/=\s\\]|<br ?/?>|[\"']\s{0,20}\+\s{0,20}[\"']){0,8000})",
        ),
        (
            "AWS secret access key",
            rf"(?i:secret_?access_?key){_QUOTE}\s{{0,5}}(?:=>|[:=>])\s{{0,5}}{_QUOTE}"
            rf"(?P<secret>(?:[A-Za-z0-9+]|{_SLASH}){{40}})(?![A-Za-z0-9/+=])",
        ),
        (
            "GitHub token",
            rf"{_START}(?P<secret>ghs_[0-9]{{1,12}}_eyJ[\w-]{{10,1000}}(?:\.[\w-]{{10,2000}}){{2}}"
            r"|gh[opsur]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59})"
            r"(?![A-Za-z0-9])",
        ),
        (
            "GitLab token",
            rf"{_START}(?P<secret>gl(?:pat|dt|rt|ptt|cbt|oas|ft|agent|soat|imt|ffct)-[\w-]{{20,300}}"
            r"(?:\.[0-9a-z]{2})?(?:\.[0-9a-z]{9})?)",
        ),
        (
            "Slack token",
            rf"{_START}(?P<secret>(?:(?:xoxe\.)?xox[abeprs]|xapp)-[0-9]{{1,15}}-[A-Za-z0-9-]{{20,300}})",
        ),
        (
            "Slack webhook",
            rf"(?P<secret>hooks\.slack\.com{_SLASH}services{_SLASH}T\w{{8,12}}{_SLASH}B\w{{8,12}}"
            rf"{_SLASH}[A-Za-z0-9]{{24}})",
        ),
        ("Stripe secret key", rf"{_START}(?P<secret>[rs]k_live_[A-Za-z0-9]{{24,247}})"),
        ("SendGrid API key", rf"{_START}(?P<secret>SG\.[\w-]{{22}}\.[\w-]{{43}})"),
        ("npm token", rf"{_START}(?P<secret>npm_[A-Za-z0-9]{{36}})(?![A-Za-z0-9])"),
        (
            "Shopify token",
            rf"{_START}(?P<secret>shp(?:at|ca|pa|ss)_[0-9a-fA-F]{{32}})(?![A-Za-z0-9])",
        ),
        (
            "OpenAI API key",
            rf"{_START}(?P<secret>sk-(?:(?:proj|svcacct|admin)-[\w-]{{40,250}}"
            r"|[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}))",
        ),
    )
)

# Up to the end marker or the end of the text, whatever is in between. In URLs, the spaces of
# the markers are encoded.
_KEY_NAME = r"[A-Z0-9 +%]{0,60}PRIVATE(?: |\+|%20)KEY(?:(?: |\+|%20)BLOCK)?-----"
_PRIVATE_KEY_RE = re.compile(rf"-----BEGIN{_KEY_NAME}.*?(?:-----END{_KEY_NAME}|\Z)", re.DOTALL)

# Patterns that match common secret-like values, with their replacements. Key
# names are kept so that a reader can still tell what was redacted.
_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"(Authorization[\"']?\s*[=:]\s*[\"']?Basic\s+)[\w+/=-]+", re.IGNORECASE),
        rf"\1{REDACTED_MARKER}",
    ),
    (re.compile(r"\bBearer\s+[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE), f"Bearer {REDACTED_MARKER}"),
    (re.compile(r"\beyJ[\w-]{1,4000}\.[\w-]+(?:\.[\w-]*)?"), REDACTED_MARKER),
    (re.compile(r"\b(?:AKIA|ASIA|AROA)[A-Z0-9]{16}\b"), REDACTED_MARKER),
    (
        re.compile(
            r"(password|passwd|secret|token|api[_\-]?key)(\\{0,3}[\"']?\s*[=:]\s*)(?!\[?REDACTED)"
            r"(\\{0,3}[\"']?)[^\s\"'&<>;]{6,}",
            re.IGNORECASE,
        ),
        rf"\1\2\3{REDACTED_MARKER}",
    ),
    (_URL_USERINFO_RE, rf"\1{REDACTED_MARKER}@"),
)

# Bounds the time that a hostile text can take, and more than any secret in it has.
_MAX_REDACTED_CHARS = 64_000
_LONGEST_SECRET = 8_000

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


def _redact_secret(match: re.Match[str]) -> str:
    start, end = (position - match.start() for position in match.span("secret"))
    return f"{match[0][:start]}{REDACTED_MARKER}{match[0][end:]}"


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
    # Stripped first, since they could split a secret so that no pattern recognises it.
    text = _CONTROL_CHARS_RE.sub("", text)
    text = _TEXT_PARAM_RE.sub(_redact_param, text)
    # Whole private keys go first: the format below would remove only their beginning.
    text = _PRIVATE_KEY_RE.sub(REDACTED_MARKER, text)
    for _, secret_format in SECRET_FORMATS:
        text = secret_format.sub(_redact_secret, text)
    for pattern, replacement in _SECRET_PATTERNS:
        text = pattern.sub(replacement, text)
    return text


def truncate(text: str, max_length: int) -> str:
    """Shorten text to at most max_length characters, marking the cut with an ellipsis."""
    return text if len(text) <= max_length else text[: max_length - 1] + "…"


def display_url(url: str) -> str:
    """Return a quoted, redacted, and shortened URL for log and error messages."""
    # Redacted first, since a token that is cut in half has no format anymore.
    return repr(truncate(redact_text(redact_url_query_params(url)), 200))


def safe_excerpt(text: str, max_length: int = 2048) -> str:
    """
    Redact text and shorten it to max_length characters for use as evidence.

    The whole text is redacted before the final cut, because truncating first could
    leave half a secret that no pattern recognises. Only of a very long text the end
    is left out, together with a secret that could be cut there.
    """
    redacted = redact_text(text[:_MAX_REDACTED_CHARS])
    if len(text) > _MAX_REDACTED_CHARS:
        redacted = redacted[:-_LONGEST_SECRET]
    return truncate(redacted, max_length)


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
