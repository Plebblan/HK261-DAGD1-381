"""Launch isolated, gateway-routed browser sessions for one actor at a time."""

from __future__ import annotations

import asyncio
import hashlib
import logging
import re
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncGenerator

from src.common.logging import log_context

from .base import ExchangeObserver, GatewaySender

logger = logging.getLogger(__name__)


def actor_profile_path(profile_root: str | Path, actor: str) -> Path:
    """Return a stable, filesystem-safe profile directory unique to an actor."""
    label = re.sub(r"[^A-Za-z0-9._-]+", "_", actor).strip("._-") or "actor"
    label = label[:48]
    suffix = hashlib.sha256(actor.encode("utf-8")).hexdigest()[:12]
    return Path(profile_root).expanduser().resolve() / f"{label}-{suffix}"


@asynccontextmanager
async def launch_capture(
    actor: str,
    profile_root: str | Path,
    *,
    gateway_sender: GatewaySender,
    on_exchange: ExchangeObserver | None = None,
    headless: bool = True,
) -> AsyncGenerator[Any, None]:
    """Start a persistent Chromium session routed through ``gateway_sender``.

    The sender must forward requests through the shared gateway and return a
    ``CaptureResponse``. Requests fail closed if the sender raises or returns an
    invalid response. Browser service workers are blocked so they cannot bypass
    Playwright's route handler.
    """
    if not actor or not actor.strip():
        raise ValueError("actor label is required")
    profile_dir = actor_profile_path(profile_root, actor)
    profile_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    profile_dir.chmod(0o700)
    try:
        from playwright.async_api import async_playwright
    except ImportError as exc:
        raise RuntimeError("capture requires the optional Playwright dependency and browser install") from exc
    from .crawler import make_gateway_route

    async with async_playwright() as playwright:
        context = await playwright.chromium.launch_persistent_context(
            user_data_dir=str(profile_dir),
            headless=headless,
            service_workers="block",
        )
        try:
            await context.add_init_script(path=str(Path(__file__).with_name("field_access.js")))
            await context.route(
                "**/*",
                make_gateway_route(gateway_sender, on_exchange=on_exchange),
            )
            with log_context(actor=actor):
                logger.info("capture browser started profile=%s headless=%s", profile_dir.name, headless)
            yield context
        finally:
            try:
                await context.close()
            except asyncio.CancelledError:
                raise
            except Exception:
                with log_context(actor=actor):
                    logger.exception("capture action_failure: browser context did not close cleanly")
                raise


__all__ = ["GatewaySender", "actor_profile_path", "launch_capture"]
