"""
Zelythion login support.

The operator supplies the headers of a session that is already logged in, such as
a session cookie or a bearer token. The scanner never submits login forms.

Safety properties:
- Credentials are sent only to URLs in scope, and never over plain HTTP when the
  target uses HTTPS.
- Values that the target echoes back are removed from responses before anything
  else sees them, so they cannot reach findings, errors, or reports.
"""

from __future__ import annotations

import base64
import binascii
import html
import re
import urllib.parse
from collections.abc import Iterable, Mapping
from pathlib import Path

from pydantic import SecretStr

from zelythion.utils import URL_REDACTED_MARKER

# Headers that the HTTP client relies on, or that identify the scanner.
_RESERVED_HEADERS: frozenset[str] = frozenset(
    {
        "accept-encoding",
        "connection",
        "content-length",
        "expect",
        "host",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "user-agent",
    }
)

_HEADER_NAME_RE = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
_HEADER_VALUE_RE = re.compile(r"[\x20-\x7e]+")

# Shorter values are too likely to appear in a page by coincidence.
_MIN_SCRUBBED_LENGTH = 8

_LOGIN_SEGMENTS: frozenset[str] = frozenset({"log-in", "login", "sign-in", "signin", "wp-login"})


def parse_auth_headers(arguments: Iterable[str]) -> dict[str, SecretStr]:
    """
    Parse "Name: value" arguments, reading those that start with @ from a file.

    A file holds one header per line. Blank lines and lines starting with # are
    ignored.

    Raises:
        ValueError: If a header is malformed or repeated. Messages never contain
            the value.
        OSError: If a file cannot be read.
    """
    lines: list[str] = []
    for argument in arguments:
        if argument.startswith("@"):
            content = Path(argument[1:]).read_text(encoding="utf-8")
            stripped = (line.strip() for line in content.splitlines())
            lines.extend(line for line in stripped if line and not line.startswith("#"))
        else:
            lines.append(argument)

    headers: dict[str, SecretStr] = {}
    for line in lines:
        name, separator, value = line.partition(":")
        if not separator:
            raise ValueError("A login header must look like 'Name: value'.")
        name = name.strip().lower()
        if name in headers:
            hint = " Combine cookies with '; '." if name == "cookie" else ""
            raise ValueError(f"The login header {name!r} was given more than once.{hint}")
        headers[name] = SecretStr(value.strip())
    return headers


def validate_auth_header(name: str, value: str) -> None:
    """
    Check that a header can be sent safely.

    Raises:
        ValueError: If it cannot. The message never contains the value.
    """
    if not _HEADER_NAME_RE.fullmatch(name):
        raise ValueError("A login header has an invalid name.")
    if name.lower() in _RESERVED_HEADERS:
        raise ValueError(f"The header {name!r} is controlled by the scanner.")
    if not _HEADER_VALUE_RE.fullmatch(value):
        raise ValueError(
            f"The value of the login header {name!r} is empty or contains invalid characters."
        )


def is_login_url(url: str) -> bool:
    """Return True if a URL's path looks like a login page."""
    segments = urllib.parse.urlparse(url).path.lower().replace("_", "-").split("/")
    return any(segment.partition(".")[0] in _LOGIN_SEGMENTS for segment in segments)


class Credentials:
    """
    The login headers of a scan.

    Args:
        target: The scan target, which decides where credentials may be sent.
        headers: Header names and values. Empty for an anonymous scan.
    """

    def __init__(self, target: str, headers: Mapping[str, SecretStr]) -> None:
        self._headers = {name: value.get_secret_value() for name, value in headers.items()}
        self._https_only = target.startswith("https://")

        secrets = {
            variant
            for name, value in self._headers.items()
            for secret in _secret_parts(name, value)
            for variant in _encoded_variants(secret)
            if len(variant) >= _MIN_SCRUBBED_LENGTH
        }
        # Longest first, so that a value is not cut short by one that it contains.
        pattern = "|".join(re.escape(s) for s in sorted(secrets, key=lambda s: (-len(s), s)))
        self._text_re = re.compile(pattern) if secrets else None
        self._bytes_re = re.compile(pattern.encode()) if secrets else None

    def __bool__(self) -> bool:
        return bool(self._headers)

    def headers_for(self, url: str) -> dict[str, str]:
        """Return the headers to send to a URL that is already known to be in scope."""
        if self._https_only and not url.startswith("https://"):
            return {}
        return dict(self._headers)

    def scrub(self, text: str) -> str:
        """Remove credentials from text."""
        return self._text_re.sub(URL_REDACTED_MARKER, text) if self._text_re else text

    def scrub_bytes(self, body: bytes) -> bytes:
        """Remove credentials from a response body."""
        marker = URL_REDACTED_MARKER.encode()
        return self._bytes_re.sub(marker, body) if self._bytes_re else body


def _secret_parts(name: str, value: str) -> set[str]:
    """Return the parts of a header value that are secret on their own."""
    parts = {value}
    if name.lower() == "cookie":
        for pair in value.split(";"):
            parts.add(pair.partition("=")[2].strip().strip('"'))
        return parts

    scheme, _, credentials = value.partition(" ")
    if credentials:
        parts.add(credentials.strip())
    if scheme.lower() == "basic":
        try:
            decoded = base64.b64decode(credentials, validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError):
            return parts
        parts |= {decoded, decoded.partition(":")[2]}
    return parts


def _encoded_variants(secret: str) -> set[str]:
    """Return a secret in the encodings in which a page is likely to repeat it."""
    quoted = {urllib.parse.quote(secret, safe=""), urllib.parse.quote_plus(secret)}
    lowercase = {re.sub(r"%[0-9A-F]{2}", lambda m: m.group().lower(), text) for text in quoted}
    return {secret, urllib.parse.unquote(secret), html.escape(secret), *quoted, *lowercase}
