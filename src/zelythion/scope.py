"""
Zelythion scope enforcement.

The scope module is the authoritative gatekeeper for all network destinations.
Every URL, including redirects and discovered links, must pass scope validation
before a request is made.

Safety properties enforced here:
- Scheme restriction (https/http only).
- Private, loopback, link-local, multicast, and reserved IP rejection, including
  the alternative spellings of an IPv4 address that the OS resolver accepts
  (2130706433, 0x7f000001, 127.1) and IPv4 addresses embedded in IPv6.
- Cloud metadata endpoint blocking (169.254.169.254, etc.).
- Host and port allowlist enforcement.
- Rejection of URLs with embedded credentials or ambiguous authorities.
- URL normalization and a maximum URL length.

Hostnames are checked here by name only. The addresses they resolve to are
checked when the connection is made, in zelythion.transport.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import urllib.parse
from dataclasses import dataclass, field

from zelythion.errors import PrivateDestinationError, SchemeError, ScopeError
from zelythion.utils import display_url

__all__ = [
    "ALLOWED_SCHEMES",
    "DEFAULT_PORTS",
    "PrivateDestinationError",
    "SchemeError",
    "ScopeError",
    "ScopeSpec",
    "ScopeValidator",
    "effective_port",
    "normalize_url",
]

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

DEFAULT_PORTS: dict[str, int] = {"http": 80, "https": 443}

ALLOWED_SCHEMES: frozenset[str] = frozenset(DEFAULT_PORTS)

# Maximum permitted URL length. Prevents resource exhaustion from huge URLs.
MAX_URL_LENGTH = 4096

# Cloud metadata service addresses. Never reachable, not even in lab mode.
CLOUD_METADATA_IPS: frozenset[IPAddress] = frozenset(
    ipaddress.ip_address(address)
    for address in (
        "169.254.169.254",  # AWS / GCP / Azure instance metadata
        "fd00:ec2::254",  # AWS IPv6 metadata
        "100.100.100.200",  # Alibaba Cloud metadata
        "168.63.129.16",  # Azure platform endpoint
        "192.0.0.192",  # Oracle Cloud metadata
    )
)

CLOUD_METADATA_HOSTNAMES: frozenset[str] = frozenset(
    {"metadata", "metadata.google.internal", "metadata.internal"}
)

# IP address categories that lab mode permits.
_LAB_MODE_CATEGORIES: frozenset[str] = frozenset({"loopback", "private"})

# NAT64 well-known prefix (RFC 6052): the low 32 bits are an IPv4 address.
_NAT64_PREFIX = ipaddress.IPv6Network("64:ff9b::/96")

# Characters that URL parsers disagree about, or that hide the real host.
_AMBIGUOUS_AUTHORITY_RE = re.compile(r"[\\\s\x00-\x1f\x7f]")


# ---------------------------------------------------------------------------
# URL helpers
# ---------------------------------------------------------------------------


def effective_port(parsed: urllib.parse.ParseResult) -> int | None:
    """Return the explicit port, or the default port for the URL's scheme."""
    return parsed.port if parsed.port is not None else DEFAULT_PORTS.get(parsed.scheme)


def normalize_url(raw_url: str) -> str:
    """
    Return the URL with a lowercase scheme and host, no default port, and no fragment.

    Raises:
        ValueError: If the URL cannot be parsed or its port is invalid.
    """
    parsed = urllib.parse.urlparse(raw_url.strip())
    netloc = parsed.netloc.lower().removesuffix(":")
    if parsed.port is not None and parsed.port == DEFAULT_PORTS.get(parsed.scheme):
        netloc = netloc.rpartition(":")[0]
    # Fragments are client-side only and must not be sent.
    return urllib.parse.urlunparse(parsed._replace(netloc=netloc, fragment=""))


# ---------------------------------------------------------------------------
# Dataclass: ScopeSpec
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ScopeSpec:
    """
    Defines the authorized scope for a scan.

    Attributes:
        allowed_hosts: Explicit set of permitted hostnames. Populated from the
            target URL unless overridden.
        allow_subdomains: When True, subdomains of allowed_hosts are permitted.
        allowed_ports: Permitted ports, or None to permit any port.
    """

    allowed_hosts: frozenset[str] = field(default_factory=frozenset)
    allow_subdomains: bool = False
    allowed_ports: frozenset[int] | None = None

    def is_host_in_scope(self, hostname: str) -> bool:
        """Return True if the hostname is within the configured scope."""
        hostname = hostname.lower().rstrip(".")
        if hostname in self.allowed_hosts:
            return True
        return self.allow_subdomains and any(
            hostname.endswith(f".{allowed}") for allowed in self.allowed_hosts
        )

    def is_port_in_scope(self, port: int | None) -> bool:
        """Return True if the port is within the configured scope."""
        return self.allowed_ports is None or port in self.allowed_ports


# ---------------------------------------------------------------------------
# ScopeValidator
# ---------------------------------------------------------------------------


class ScopeValidator:
    """
    Validates and normalizes URLs for scope and safety.

    Args:
        lab_mode: Permit loopback and private destinations, for scanning local
            test environments. Link-local, multicast, reserved, and cloud
            metadata destinations stay blocked.
    """

    def __init__(self, *, lab_mode: bool = False) -> None:
        self._lab_mode = lab_mode

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def validate_target_url(self, raw_url: str) -> str:
        """
        Validate a user-supplied target URL and return a normalized form.

        Raises:
            ScopeError: If the URL fails any safety or scheme check.
        """
        return self._validate(raw_url)[0]

    def validate_url_in_scope(self, raw_url: str, scope: ScopeSpec) -> str:
        """
        Validate a URL that must also fall within the defined scan scope.

        Raises:
            ScopeError: If the URL fails safety checks or is outside scope.
        """
        normalized, parsed = self._validate(raw_url)
        if not scope.is_host_in_scope(parsed.hostname or ""):
            raise ScopeError(
                f"{display_url(normalized)} is outside the authorized scan scope "
                f"(allowed hosts: {', '.join(sorted(scope.allowed_hosts))})."
            )
        if not scope.is_port_in_scope(effective_port(parsed)):
            raise ScopeError(
                f"{display_url(normalized)} is outside the authorized scan scope "
                f"(allowed ports: {', '.join(map(str, sorted(scope.allowed_ports or ())))})."
            )
        return normalized

    def build_scope_from_target(self, target_url: str) -> ScopeSpec:
        """
        Build a ScopeSpec from a validated target URL.

        The scope allows only the target's exact hostname. A target on a default
        port also allows the other default port, so that upgrades from HTTP to
        HTTPS stay in scope. A target on a custom port allows that port alone.
        """
        parsed = urllib.parse.urlparse(target_url)
        hostname = (parsed.hostname or "").lower().rstrip(".")
        port = effective_port(parsed)
        default_ports = frozenset(DEFAULT_PORTS.values())
        ports = default_ports if port is None or port in default_ports else frozenset({port})
        return ScopeSpec(allowed_hosts=frozenset({hostname}), allowed_ports=ports)

    def check_ip(self, ip: IPAddress) -> None:
        """
        Reject an IP address that must not be contacted.

        Raises:
            PrivateDestinationError: If the address is not publicly routable, or
                is a cloud metadata endpoint.
        """
        ip = _unwrap_embedded_ipv4(ip)
        if ip in CLOUD_METADATA_IPS:
            raise PrivateDestinationError(f"{ip} is a cloud metadata endpoint.")

        category = _unsafe_ip_category(ip)
        if category is None:
            return
        if category in _LAB_MODE_CATEGORIES:
            if self._lab_mode:
                return
            hint = " Use --lab-mode to scan local test environments."
        else:
            hint = ""
        raise PrivateDestinationError(
            f"{ip} ({category} address) is not permitted as a scan target.{hint}"
        )

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _validate(self, raw_url: str) -> tuple[str, urllib.parse.ParseResult]:
        """Run every check that does not depend on the scan scope."""
        if len(raw_url) > MAX_URL_LENGTH:
            raise ScopeError(
                f"URL exceeds the maximum permitted length ({MAX_URL_LENGTH} characters): "
                f"{display_url(raw_url)}"
            )
        try:
            normalized = normalize_url(raw_url)
        except ValueError as exc:
            raise ScopeError(f"Malformed URL {display_url(raw_url)}: {exc}") from exc

        parsed = urllib.parse.urlparse(normalized)
        # The scheme comes first: javascript: and data: URLs have no host to check.
        if not parsed.scheme:
            raise SchemeError(
                f"URL has no scheme: {display_url(normalized)}. Start it with https:// or http://."
            )
        if parsed.scheme not in ALLOWED_SCHEMES:
            raise SchemeError(
                f"URL scheme {parsed.scheme!r} is not permitted. "
                f"Use one of: {', '.join(sorted(ALLOWED_SCHEMES))}."
            )
        if parsed.username is not None or parsed.password is not None:
            raise ScopeError("URLs with embedded credentials (user:password@host) are not allowed.")
        if not parsed.hostname:
            raise ScopeError(f"URL has no host: {display_url(normalized)}")
        if _AMBIGUOUS_AUTHORITY_RE.search(parsed.netloc):
            raise ScopeError(f"URL host contains invalid characters: {display_url(normalized)}")
        self._check_host_safety(parsed.hostname)
        return normalized, parsed

    def _check_host_safety(self, hostname: str) -> None:
        """
        Reject hosts that are recognisably private or reserved from the URL alone.

        DNS is not consulted: an answer obtained here could differ from the one
        used to connect. zelythion.transport checks resolved addresses.
        """
        hostname = hostname.lower().rstrip(".")
        if hostname in CLOUD_METADATA_HOSTNAMES:
            raise PrivateDestinationError(f"{hostname!r} is a cloud metadata endpoint.")
        if hostname == "localhost" or hostname.endswith(".localhost"):
            if not self._lab_mode:
                raise PrivateDestinationError(
                    f"{hostname!r} is a loopback name and is not permitted as a scan target. "
                    "Use --lab-mode to scan local test environments."
                )
            return
        ip = _parse_ip(hostname)
        if ip is not None:
            self.check_ip(ip)


def _parse_ip(hostname: str) -> IPAddress | None:
    """Parse an IP literal, including the legacy IPv4 forms the OS resolver accepts."""
    try:
        return ipaddress.ip_address(hostname)
    except ValueError:
        pass
    try:
        return ipaddress.IPv4Address(socket.inet_aton(hostname))
    except (OSError, UnicodeEncodeError):
        return None


def _unwrap_embedded_ipv4(ip: IPAddress) -> IPAddress:
    """Return the IPv4 address carried inside a mapped, 6to4, or NAT64 IPv6 address."""
    if isinstance(ip, ipaddress.IPv4Address):
        return ip
    if ip in _NAT64_PREFIX:
        return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return ip.ipv4_mapped or ip.sixtofour or ip


def _unsafe_ip_category(ip: IPAddress) -> str | None:
    """Name the non-public range an address belongs to, or None if it is public."""
    if ip.is_unspecified:
        return "unspecified"
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link-local"
    if ip.is_multicast:
        return "multicast"
    if ip.is_reserved:
        return "reserved"
    return None if ip.is_global else "private"
