"""
Zelythion connection-time address validation.

Checking a hostname before a request cannot tell where the connection will go:
a public name may resolve to a private address, or resolve differently between
the check and the connection (DNS rebinding).

AddressPinningTransport closes that gap. It resolves each hostname once per
scan, rejects it if any address is unsafe, and then connects to the validated
address itself, so no second lookup can change the destination. The Host header
and TLS server name still carry the original hostname, which means certificate
verification is unaffected.

Proxy environment variables (HTTP_PROXY and friends) are deliberately ignored.
A proxy resolves names on its own side, where the result cannot be validated.
"""

from __future__ import annotations

import ipaddress
import socket
import ssl
import threading
from collections.abc import Callable

import httpx

from zelythion.errors import PrivateDestinationError
from zelythion.scope import ScopeValidator

Resolver = Callable[[str], list[str]]

# How many of a host's addresses to try before giving up on a connection.
_MAX_ADDRESS_ATTEMPTS = 4


def resolve_host(hostname: str) -> list[str]:
    """Resolve a hostname to its unique addresses, in the order the OS prefers them."""
    records = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    return list(dict.fromkeys(str(sockaddr[0]) for *_, sockaddr in records))


class AddressPinningTransport(httpx.BaseTransport):
    """
    Transport that only ever connects to addresses it has validated.

    Args:
        inner: Transport that performs the actual request.
        validator: Decides which addresses are safe.
        resolver: Name resolution function, replaceable for testing.
    """

    def __init__(
        self,
        inner: httpx.BaseTransport,
        validator: ScopeValidator,
        resolver: Resolver = resolve_host,
    ) -> None:
        self._inner = inner
        self._validator = validator
        self._resolver = resolver
        self._addresses: dict[str, list[str]] = {}
        self._lock = threading.Lock()

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        hostname = request.url.raw_host.decode("ascii")
        error: httpx.TransportError | None = None

        # Try each address in turn, so that a host with an unreachable IPv6
        # address still works over IPv4.
        for address in self._resolve(hostname)[:_MAX_ADDRESS_ATTEMPTS]:
            try:
                response = self._inner.handle_request(_pin(request, hostname, address))
            except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
                if is_tls_failure(exc):
                    # The host was reached. Falling back would only hide the cause.
                    raise
                error = exc
                continue
            self._prefer(hostname, address)
            return response

        raise error or httpx.ConnectError(f"{hostname!r} has no addresses")

    def close(self) -> None:
        self._inner.close()

    def _resolve(self, hostname: str) -> list[str]:
        """Return the validated addresses for a host, looking them up at most once."""
        with self._lock:
            if hostname not in self._addresses:
                try:
                    addresses = self._resolver(hostname)
                except (OSError, UnicodeError) as exc:
                    raise httpx.ConnectError(f"could not resolve {hostname!r}: {exc}") from exc
                self._check_addresses(hostname, addresses)
                self._addresses[hostname] = addresses
            return list(self._addresses[hostname])

    def _prefer(self, hostname: str, address: str) -> None:
        """Move an address that worked to the front, so later requests start with it."""
        with self._lock:
            known = self._addresses[hostname]
            if known[0] != address:
                self._addresses[hostname] = [address, *(a for a in known if a != address)]

    def _check_addresses(self, hostname: str, addresses: list[str]) -> None:
        for address in addresses:
            try:
                self._validator.check_ip(ipaddress.ip_address(address))
            except PrivateDestinationError as exc:
                raise PrivateDestinationError(f"{hostname!r} resolves to {exc}") from exc


def is_tls_failure(exc: BaseException) -> bool:
    """Return True if a TLS error is anywhere in the exception's cause chain."""
    current: BaseException | None = exc
    while current is not None:
        if isinstance(current, ssl.SSLError):
            return True
        current = current.__cause__ or current.__context__
    return False


def _pin(request: httpx.Request, hostname: str, address: str) -> httpx.Request:
    """Copy a request so that it connects to address while keeping its Host and SNI."""
    return httpx.Request(
        method=request.method,
        url=request.url.copy_with(host=address),
        headers=request.headers,
        stream=request.stream,
        extensions={**request.extensions, "sni_hostname": hostname},
    )
