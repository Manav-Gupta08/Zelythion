"""
Unit tests for connection-time address validation.

Name resolution and the network are replaced by fakes, so no lookups or
connections are made.
"""

from __future__ import annotations

import ssl

import httpx
import pytest

from zelythion.errors import PrivateDestinationError
from zelythion.scope import ScopeValidator
from zelythion.transport import AddressPinningTransport


class FakeNetwork:
    """Resolves names from a table and records the requests that are sent."""

    def __init__(self, *answers: list[str], failures: dict[str, Exception] | None = None) -> None:
        self.answers = list(answers)
        self.failures = failures or {}
        self.lookups = 0
        self.requests: list[httpx.Request] = []

    def resolve(self, hostname: str) -> list[str]:
        self.lookups += 1
        return self.answers.pop(0)

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if request.url.host in self.failures:
            raise self.failures[request.url.host]
        return httpx.Response(200)

    @property
    def contacted(self) -> list[str]:
        return [request.url.host for request in self.requests]

    def client(self, *, lab_mode: bool = False) -> httpx.Client:
        return httpx.Client(
            transport=AddressPinningTransport(
                inner=httpx.MockTransport(self.handle),
                validator=ScopeValidator(lab_mode=lab_mode),
                resolver=self.resolve,
            )
        )


class TestAddressValidation:
    @pytest.mark.parametrize(
        "address", ["127.0.0.1", "10.0.0.5", "169.254.169.254", "::1", "fd00::1", "::ffff:10.0.0.1"]
    )
    def test_public_name_with_unsafe_address_blocked(self, address: str) -> None:
        network = FakeNetwork([address])
        with pytest.raises(PrivateDestinationError, match="rebind.example"):
            network.client().get("https://rebind.example/")
        assert network.requests == []

    def test_one_unsafe_address_among_several_blocks_the_host(self) -> None:
        network = FakeNetwork(["93.184.216.34", "10.0.0.1"])
        with pytest.raises(PrivateDestinationError):
            network.client().get("https://mixed.example/")
        assert network.requests == []

    def test_lab_mode_allows_loopback_but_not_metadata(self) -> None:
        network = FakeNetwork(["127.0.0.1"])
        assert network.client(lab_mode=True).get("http://dev.example/").status_code == 200
        with pytest.raises(PrivateDestinationError):
            FakeNetwork(["169.254.169.254"]).client(lab_mode=True).get("http://dev.example/")


class TestPinning:
    def test_connects_to_address_with_original_host_and_sni(self) -> None:
        network = FakeNetwork(["93.184.216.34"])
        response = network.client().get("https://site.example:8443/path?q=1")

        sent = network.requests[0]
        assert str(sent.url) == "https://93.184.216.34:8443/path?q=1"
        assert sent.headers["host"] == "site.example:8443"
        assert sent.extensions["sni_hostname"] == "site.example"
        # The caller still sees the URL it asked for.
        assert str(response.url) == "https://site.example:8443/path?q=1"

    def test_second_lookup_cannot_change_the_destination(self) -> None:
        network = FakeNetwork(["93.184.216.34"], ["127.0.0.1"])
        client = network.client()
        client.get("https://site.example/a")
        client.get("https://site.example/b")
        assert network.lookups == 1
        assert network.contacted == ["93.184.216.34", "93.184.216.34"]


class TestFallback:
    def test_unreachable_address_skipped_and_remembered(self) -> None:
        network = FakeNetwork(
            ["2606:4700::1", "93.184.216.34"],
            failures={"2606:4700::1": httpx.ConnectError("no route")},
        )
        client = network.client()
        client.get("https://site.example/a")
        client.get("https://site.example/b")
        assert network.contacted == ["2606:4700::1", "93.184.216.34", "93.184.216.34"]

    def test_tls_failure_not_hidden_by_fallback(self) -> None:
        error = httpx.ConnectError("certificate verify failed")
        error.__cause__ = ssl.SSLCertVerificationError("certificate verify failed")
        network = FakeNetwork(
            ["93.184.216.34", "93.184.216.35"],
            failures={
                "93.184.216.34": error,
                "93.184.216.35": httpx.ConnectError("refused"),
            },
        )
        with pytest.raises(httpx.ConnectError, match="certificate"):
            network.client().get("https://site.example/")
        assert network.contacted == ["93.184.216.34"]

    def test_resolution_failure_is_a_connect_error(self) -> None:
        def fail(hostname: str) -> list[str]:
            raise OSError("name not known")

        transport = AddressPinningTransport(
            httpx.MockTransport(lambda request: httpx.Response(200)), ScopeValidator(), fail
        )
        with (
            httpx.Client(transport=transport) as client,
            pytest.raises(httpx.ConnectError, match="could not resolve"),
        ):
            client.get("https://missing.example/")

    def test_host_without_addresses_is_a_connect_error(self) -> None:
        with pytest.raises(httpx.ConnectError, match="no addresses"):
            FakeNetwork([]).client().get("https://empty.example/")
