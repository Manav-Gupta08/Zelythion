"""
Unit tests for how the renderer starts and fails. They need no browser.

Rendering itself is tested in tests/integration/test_browser.py.
"""

from __future__ import annotations

import asyncio
import sys
import threading
from types import SimpleNamespace
from typing import TYPE_CHECKING, cast
from unittest.mock import AsyncMock

import httpx
import pytest

from zelythion import browser
from zelythion.browser import BrowserRenderer
from zelythion.config import ScanConfig
from zelythion.errors import RenderError
from zelythion.http_client import BoundedHttpClient
from zelythion.models import ScanStatus
from zelythion.orchestrator import ScanOrchestrator
from zelythion.scope import ScopeValidator

if TYPE_CHECKING:
    from playwright.async_api import Playwright

TARGET = "https://example.com/"
CONFIG = ScanConfig(target=TARGET, render=True)
TRANSPORT = httpx.MockTransport(lambda request: httpx.Response(200))


def _renderer() -> BrowserRenderer:
    scope = ScopeValidator().build_scope_from_target(TARGET)
    return BrowserRenderer(CONFIG, BoundedHttpClient(CONFIG, scope, TRANSPORT))


class TestStartup:
    def test_missing_extra_fails_the_scan_with_a_hint(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setitem(sys.modules, "playwright.async_api", None)
        result = ScanOrchestrator(CONFIG, transport=TRANSPORT).run()
        assert result.status == ScanStatus.failed
        assert browser.INSTALL_HINT in result.errors[0]
        assert result.stats.total_requests == 0

    @pytest.mark.parametrize(
        ("problem", "advice"),
        [
            ("Executable doesn't exist at /x\nCall log: ...", "playwright install"),
            ("Chromium distribution 'chrome' is not found at /x\nRun ...", "playwright install"),
            ("Timeout 60000ms exceeded.\nCall log: ...", "did not start: Timeout 60000ms"),
            ("Chromium sandboxing failed!\nCall log: ...", "sandbox"),
            ("Target closed\n[err] No usable sandbox! If you are running ...", "sandbox"),
            ("Target closed\n[err] Running as root without --no-sandbox is ...", "sandbox"),
        ],
    )
    def test_advice_fits_the_problem(self, problem: str, advice: str) -> None:
        launch = AsyncMock(side_effect=RuntimeError(problem))
        playwright = SimpleNamespace(chromium=SimpleNamespace(launch=launch))
        renderer = _renderer()
        renderer._dead_end.bind(("127.0.0.1", 0))
        with pytest.raises(RenderError) as caught:
            asyncio.run(renderer._launch(cast("Playwright", playwright)))
        renderer._dead_end.close()
        assert advice in str(caught.value)
        assert "Call log" not in str(caught.value)
        assert all(call.kwargs["chromium_sandbox"] for call in launch.await_args_list)

    def test_browser_that_fails_is_named_rather_than_missing_ones(self) -> None:
        missing = RuntimeError("Executable doesn't exist at /x")
        launch = AsyncMock(side_effect=[missing, RuntimeError("Timeout exceeded."), missing])
        playwright = SimpleNamespace(chromium=SimpleNamespace(launch=launch))
        renderer = _renderer()
        renderer._dead_end.bind(("127.0.0.1", 0))
        with pytest.raises(RenderError, match="did not start: Timeout exceeded"):
            asyncio.run(renderer._launch(cast("Playwright", playwright)))
        renderer._dead_end.close()

    def test_browser_that_hangs_is_given_up(self, monkeypatch: pytest.MonkeyPatch) -> None:
        async def hang(self: BrowserRenderer) -> None:
            await asyncio.sleep(60)

        monkeypatch.setattr(BrowserRenderer, "_start", hang)
        monkeypatch.setattr(browser, "_STARTUP_SECONDS", 0.05)
        threads = threading.active_count()
        with pytest.raises(RenderError, match="did not start: TimeoutError"), _renderer():
            pass
        assert threading.active_count() == threads

    def test_close_is_repeatable(self, monkeypatch: pytest.MonkeyPatch) -> None:
        async def start(self: BrowserRenderer) -> None:
            pass

        monkeypatch.setattr(BrowserRenderer, "_start", start)
        with _renderer() as renderer:
            renderer.close()
        renderer.close()

    def test_page_that_cannot_be_rendered_is_reported_by_url(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        async def start(self: BrowserRenderer) -> None:
            pass  # Leaves the renderer without a browser.

        monkeypatch.setattr(BrowserRenderer, "_start", start)
        scope = ScopeValidator().build_scope_from_target(TARGET)
        with BoundedHttpClient(CONFIG, scope, TRANSPORT) as client:
            response = client.get(TARGET)
        with _renderer() as renderer:
            errors = renderer.render([response])
        assert list(errors) == [TARGET]
        assert "not running" in str(errors[TARGET])
        assert response.rendered_url is None
