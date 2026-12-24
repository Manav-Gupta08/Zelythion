"""
Zelythion error types.

Every exception the scanner raises on purpose derives from ZelythionError, so
callers can catch at the right granularity without importing from scattered
modules.
"""

from __future__ import annotations


class ZelythionError(Exception):
    """Base exception for all Zelythion errors."""


# ---------------------------------------------------------------------------
# Scope / destination errors
# ---------------------------------------------------------------------------


class ScopeError(ZelythionError):
    """A URL failed scope or safety validation."""


class PrivateDestinationError(ScopeError):
    """A URL references, or resolves to, a private or reserved destination."""


class SchemeError(ScopeError):
    """The URL scheme is not permitted."""


class ExcludedUrlError(ScopeError):
    """A URL is in scope, but the scan was told or decided not to request it."""


# ---------------------------------------------------------------------------
# Rendering errors
# ---------------------------------------------------------------------------


class RenderError(ZelythionError):
    """A page could not be rendered in a browser."""


# ---------------------------------------------------------------------------
# HTTP / network errors
# ---------------------------------------------------------------------------


class HttpClientError(ZelythionError):
    """Base class for HTTP client errors."""


class RequestTimeoutError(HttpClientError):
    """A network operation exceeded the configured timeout."""


class ConnectionError(HttpClientError):  # noqa: A001  (intentional shadow of builtin)
    """TCP connection could not be established."""


class TlsError(HttpClientError):
    """TLS handshake or certificate verification failed."""


class ResponseSizeError(HttpClientError):
    """Response body exceeded the configured maximum size."""


class TooManyRedirectsError(HttpClientError):
    """Response chain exceeded the configured redirect limit."""


class RedirectOutOfScopeError(HttpClientError, ScopeError):
    """A redirect destination is outside the authorized scan scope."""


class DecompressionError(HttpClientError):
    """The response body could not be decompressed."""


class RequestBudgetExceededError(HttpClientError):
    """The scan has used up its max_requests budget."""
