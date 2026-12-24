"""
Full scans over real sockets.

Mock transports skip DNS, TLS, and streaming, so these tests run the installed
scanner against servers on the loopback interface.
"""

from __future__ import annotations

import json
import os
import shutil
import ssl
import subprocess
import sys
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from zelythion.config import ScanConfig
from zelythion.models import ScanResult, ScanStatus
from zelythion.orchestrator import ScanOrchestrator

PAGES = {
    "/": b'<a href="/files/">files</a><a href="http://169.254.169.254/">metadata</a>',
    "/files/": b"<title>Index of /files</title>",
}


SESSION = "0123456789abcdef"  # pragma: allowlist secret


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path.startswith("/account"):
            self._account()
            return
        body = PAGES.get(self.path)
        self.send_response(404 if body is None else 200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Set-Cookie", "sid=SUPERSECRET; Path=/")
        self.send_header("Set-Cookie", "theme=dark; Path=/")
        self.send_header("X-Powered-By", "Caf\u00e9 \u4e2d".encode().decode("latin-1"))
        self.end_headers()
        self.wfile.write(body or b"not found")

    def _account(self) -> None:
        """Pages behind a login. Logging out ends the session for good."""
        sessions: set[str] = self.server.sessions  # type: ignore[attr-defined]
        if self.headers.get("Cookie") not in {f"sid={session}" for session in sessions}:
            self.send_response(302)
            self.send_header("Location", "/login")
            self.end_headers()
            return
        if self.path == "/account/logout":
            sessions.clear()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(
            b'<a href="/account/logout">log out</a><a href="/account/orders">orders</a>'
            + f"<p>Your session is {SESSION}. ORA-00001 {SESSION}</p>".encode()
        )

    def log_message(self, format: str, *args: object) -> None:
        pass


@contextmanager
def _serve(tls: ssl.SSLContext | None = None) -> Iterator[str]:
    """Run a server on a free port and yield its URL."""
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.sessions = {SESSION}  # type: ignore[attr-defined]
    if tls:
        server.socket = tls.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
    thread.start()
    try:
        yield f"{'https' if tls else 'http'}://127.0.0.1:{server.server_port}/"
    finally:
        server.shutdown()
        thread.join()
        server.server_close()


@pytest.fixture(scope="module")
def certificate(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    """A self-signed certificate for 127.0.0.1 that expires in five days."""
    openssl = shutil.which("openssl")
    if openssl is None:
        pytest.skip("openssl is not installed")
    directory = tmp_path_factory.mktemp("tls")
    certificate, key = directory / "cert.pem", directory / "key.pem"
    subprocess.run(
        [openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "5"]
        + ["-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1"]
        + ["-keyout", str(key), "-out", str(certificate)],
        check=True,
        capture_output=True,
    )
    return certificate, key


@pytest.fixture()
def https_url(certificate: tuple[Path, Path]) -> Iterator[str]:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(*certificate)
    with _serve(context) as url:
        yield url


def _scan(url: str, *, verify_tls: bool = True) -> ScanResult:
    config = ScanConfig(
        target=url, lab_mode=True, verify_tls=verify_tls, requests_per_second=50, timeout=5
    )
    return ScanOrchestrator(config).run()


def _ids(result: ScanResult) -> set[str]:
    return {finding.check_id for finding in result.findings}


def test_http_site() -> None:
    with _serve() as url:
        result = _scan(url)
    assert result.status == ScanStatus.complete
    assert result.errors == []
    assert result.stats.pages_discovered == 2
    assert {"HDR-001", "CKI-002", "TLS-001", "DSC-001"} <= _ids(result)
    assert "SUPERSECRET" not in result.model_dump_json()


def test_untrusted_certificate_stops_the_scan(https_url: str) -> None:
    result = _scan(https_url)
    assert result.status == ScanStatus.failed
    assert "TLS error" in result.errors[0]


def test_untrusted_certificate_accepted_when_verification_is_off(https_url: str) -> None:
    result = _scan(https_url, verify_tls=False)
    assert result.status == ScanStatus.complete
    assert {"HDR-004", "CKI-001"} <= _ids(result)
    # Expiry is unknown for a certificate that was not verified.
    assert "TLS-004" not in _ids(result)


def test_trusted_certificate_close_to_expiry(
    https_url: str, certificate: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SSL_CERT_FILE", str(certificate[0]))
    result = _scan(https_url)
    assert result.status == ScanStatus.complete
    assert "TLS-004" in _ids(result)


def _run_command(url: str, output_format: str, encoding: str) -> bytes:
    process = subprocess.run(
        [sys.executable, "-m", "zelythion", "scan", url]
        + ["--yes", "--lab-mode", "--rate", "50", "--format", output_format],
        capture_output=True,
        env={**os.environ, "PYTHONIOENCODING": encoding},
        timeout=60,
    )
    assert process.returncode == 1, process.stderr  # Plain HTTP is a high severity finding.
    assert b"Traceback" not in process.stderr
    return process.stdout


@pytest.mark.parametrize("encoding", ["utf-8", "cp1252"])
def test_command_line_end_to_end(encoding: str) -> None:
    """Reports are UTF-8 even where the console is not, as on Windows."""
    with _serve() as url:
        output = _run_command(url, "json", encoding).decode("utf-8")
    report = json.loads(output)
    assert report["stats"]["pages_discovered"] == 2
    assert "Caf\u00e9 \u4e2d" in output


def test_summary_on_a_limited_console() -> None:
    with _serve() as url:
        assert b"Scan complete" in _run_command(url, "text", "ascii")


def test_pages_behind_a_login(https_url: str, tmp_path: Path) -> None:
    login = tmp_path / "login"
    report = tmp_path / "report.json"

    def scan(session: str) -> tuple[int, dict[str, Any], str]:
        login.write_text(f"Cookie: sid={session}\n", encoding="utf-8")
        process = subprocess.run(
            [sys.executable, "-m", "zelythion", "scan", f"{https_url}account", "--yes"]
            + ["--lab-mode", "--insecure", "--auth-header", f"@{login}", "-v", "-o", str(report)],
            capture_output=True,
            encoding="utf-8",
            timeout=60,
        )
        text = report.read_text(encoding="utf-8")
        return process.returncode, json.loads(text), process.stdout + process.stderr + text

    exit_code, document, everything = scan(SESSION)
    assert exit_code == 0
    assert document["authenticated"] is True
    assert document["status"] == "complete"
    assert document["stats"]["pages_discovered"] == 2  # The account and its orders.
    assert "DSC-002" in {finding["check_id"] for finding in document["findings"]}
    assert SESSION not in everything

    exit_code, document, _ = scan("expired-session")
    assert exit_code == 11
    assert document["status"] == "login_failed"


def test_loopback_blocked_without_lab_mode() -> None:
    with _serve() as url:
        result = ScanOrchestrator(ScanConfig(target=url)).run()
    assert result.status == ScanStatus.failed
    assert result.stats.total_requests == 0
