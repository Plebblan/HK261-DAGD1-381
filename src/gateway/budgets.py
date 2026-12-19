"""Budget and rate-limit helpers for gateway evaluation."""

from __future__ import annotations

import threading
import time
from collections import deque
from typing import Any, Callable, Mapping

from src.common.types import VerdictRecord

# Budgets used when the configuration names none.
DEFAULT_BUDGETS = {
    "max_requests_per_run": 5000,
    "rate_per_second": 10,
}


class RuntimeBudget:
    """Thread-safe request cap and rate limiter counting only forwarded requests."""

    def __init__(
        self,
        *,
        max_requests_per_run: int = 0,
        rate_per_second: float = 0.0,
        clock: Callable[[], float] = time.monotonic,
        zero_means_unlimited: bool = True,
        exhausted_reason: str = "budget_max_requests_per_run",
    ) -> None:
        self._max_requests = max(0, int(max_requests_per_run or 0))     # cap on forwarded requests
        self._zero_means_unlimited = zero_means_unlimited                # a cap of 0 means no cap
        self._exhausted_reason = exhausted_reason                        # verdict reason once the cap is reached
        self._rate_per_second = max(0.0, float(rate_per_second or 0.0))  # 0 means no rate limit
        self._clock = clock
        self._lock = threading.Lock()
        self._forwarded_count = 0
        self._rate_events: deque[float] = deque()                        # forward times within the last second

    @classmethod
    def from_config(
        cls,
        budgets: Mapping[str, Any] | None,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> "RuntimeBudget":
        """Run-wide budget from the configuration's ``budgets`` block."""
        cfg = budgets or {}
        return cls(
            max_requests_per_run=int(cfg.get("max_requests_per_run", 0) or 0),
            rate_per_second=float(cfg.get("rate_per_second", 0) or 0.0),
            clock=clock,
        )

    @classmethod
    def for_crawler_unsafe(
        cls,
        crawler: Mapping[str, Any] | None,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> "RuntimeBudget":
        """Separate cap for crawler unsafe-method requests.

        Reads ``crawler.budgets.max_unsafe_requests``. A missing or zero value
        allows no unsafe request (fail closed), unlike the run-wide cap.
        """
        budgets = (crawler or {}).get("budgets") or {}
        return cls(
            max_requests_per_run=int(budgets.get("max_unsafe_requests", 0) or 0),
            clock=clock,
            zero_means_unlimited=False,
            exhausted_reason="budget_crawler_unsafe_requests",
        )

    @property
    def forwarded_count(self) -> int:
        """Requests forwarded so far."""
        with self._lock:
            return self._forwarded_count

    def check(self) -> VerdictRecord | None:
        """Return a blocking VerdictRecord if budget is exhausted, else None."""
        now = self._clock()
        with self._lock:
            capped = self._max_requests > 0 or not self._zero_means_unlimited
            if capped and self._forwarded_count >= self._max_requests:
                return VerdictRecord("blocked", self._exhausted_reason)
            if self._rate_per_second > 0:
                while self._rate_events and now - self._rate_events[0] >= 1.0:
                    self._rate_events.popleft()
                if len(self._rate_events) >= self._rate_per_second:
                    return VerdictRecord("blocked", "budget_rate_per_second")
        return None

    def record_forwarded(self) -> None:
        """Count a request that was actually forwarded."""
        now = self._clock()
        with self._lock:
            self._forwarded_count += 1
            if self._rate_per_second > 0:
                while self._rate_events and now - self._rate_events[0] >= 1.0:
                    self._rate_events.popleft()
                self._rate_events.append(now)
