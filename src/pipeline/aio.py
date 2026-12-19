"""One event loop per run, shared by every traffic stage.

The client and the store writer hold asyncio primitives bound to the loop
they were first used on, so stages must not each call ``asyncio.run``.
"""

from __future__ import annotations

import asyncio
from typing import Any, Awaitable, TypeVar

T = TypeVar("T")


def run_async(ctx: Any, awaitable: Awaitable[T]) -> T:
    """Run ``awaitable`` to completion on the run's loop, creating the loop on first use."""
    if ctx.loop is None or ctx.loop.is_closed():
        ctx.loop = asyncio.new_event_loop()
    return ctx.loop.run_until_complete(awaitable)


def close_loop(ctx: Any) -> None:
    """Close the run's loop, if one was created."""
    loop = getattr(ctx, "loop", None)
    if loop is not None and not loop.is_closed():
        loop.close()
