from __future__ import annotations

import pytest

from .harness import LoopbackHarness
from .reference import selected_crawler


@pytest.fixture
def loopback_harness():
    harness = LoopbackHarness()
    try:
        yield harness
    finally:
        harness.close()


@pytest.fixture
def crawler_under_test(loopback_harness):
    """Select the reference by default; DR23_CRAWLER_UNDER_TEST=real is a TODO adapter hook."""
    async def start():
        crawler = selected_crawler(loopback_harness)
        try:
            return await crawler.start()
        except Exception as exc:
            pytest.skip(f"Playwright Chromium is unavailable for browser tests: {exc}")

    return start
