"""Run-control types shared by every layer (DR43, in-depth §11.2).

``client`` (L3) and ``store`` (L1) push signals to the orchestrator (L7)
without importing it: they hold a :class:`ControlPort`, which
``pipeline.run_control.RunControl`` implements and ``RunContext`` injects
(dependency inversion; [P] Martin, C++ Report 1996).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from enum import Enum
from typing import Protocol


class Level(str, Enum):
    NORMAL = "normal"
    THROTTLED = "throttled"
    STOPPED = "stopped"


@dataclass(frozen=True)
class ControlState:
    """Immutable snapshot; readers never see a half-applied change."""

    level: Level
    rate: float                 # requests per second, in [rate_min, rate_max]
    ceiling: float              # rate_max
    hold_until: float | None    # monotonic seconds; no send before it
    seq: int                    # change counter, stamped on every event
    reason: str | None
    since: float                # monotonic time of the last change

    @property
    def stopped(self) -> bool:
        return self.level is Level.STOPPED

    def stamp(self) -> dict:
        """``metadata.control`` of an HTTP event (Q-54)."""
        return {"level": self.level.value, "rate": self.rate, "seq": self.seq}


SIGNAL_KINDS = frozenset({"congestion", "hold", "ack", "stop"})


@dataclass(frozen=True)
class Signal:
    source: str                 # client | store | operator | egress_guard | runner
    kind: str                   # congestion | hold | ack | stop
    reason: str | None = None
    until: float | None = None  # hold: monotonic deadline
    event_id: str | None = None
    stage: str | None = None    # stop: the stage that was running

    def __post_init__(self) -> None:
        if self.kind not in SIGNAL_KINDS:
            raise ValueError(f"unknown signal kind: {self.kind!r}")
        if self.kind == "hold" and self.until is None:
            raise ValueError("a hold signal needs until")
        if self.kind == "stop" and not self.reason:
            raise ValueError("a stop signal needs a reason")


class ControlPort(Protocol):
    def snapshot(self) -> ControlState: ...

    def push(self, signal: Signal) -> None: ...


def parse_retry_after(value: str | None, *, now_wall: float | None = None) -> float | None:
    """Seconds to wait from a Retry-After value: delay-seconds or HTTP-date ([S] RFC 9110 §10.2.3).

    Returns None for a missing or unparseable value; a date in the past gives 0.
    """
    if value is None:
        return None
    text = str(value).strip()
    if text.isdigit():
        return float(int(text))
    try:
        when = parsedate_to_datetime(text)
    except (TypeError, ValueError, IndexError):
        return None
    if when is None:
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    now = datetime.now(timezone.utc).timestamp() if now_wall is None else now_wall
    return max(0.0, when.timestamp() - now)
