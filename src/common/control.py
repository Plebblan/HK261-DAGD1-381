"""Run-control types shared by every layer.

``client`` (L3) and ``store`` (L1) push signals to the orchestrator (L7)
without importing it: they hold a :class:`ControlPort`, which
``pipeline.run_control.RunControl`` implements and ``RunContext`` injects.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from enum import Enum
from typing import Protocol


class Level(str, Enum):
    """Run-control level of a run."""

    NORMAL = "normal"                        # sending at the ceiling rate
    THROTTLED = "throttled"                  # rate lowered after congestion signals
    STOPPED = "stopped"                      # nothing more is sent; final


@dataclass(frozen=True)
class ControlState:
    """Immutable snapshot; readers never see a half-applied change."""

    level: Level
    rate: float                 # requests per second, in [rate_min, rate_max]
    ceiling: float              # rate_max
    hold_until: float | None    # monotonic seconds; no send before it
    seq: int                    # change counter, stamped on every event
    reason: str | None          # reason of the last change
    since: float                # monotonic time of the last change

    @property
    def stopped(self) -> bool:
        """True once the run is stopped."""
        return self.level is Level.STOPPED

    def stamp(self) -> dict:
        """``metadata.control`` of an HTTP event."""
        return {"level": self.level.value, "rate": self.rate, "seq": self.seq}


# congestion lowers the rate, hold pauses sends, ack raises the rate, stop ends the run.
SIGNAL_KINDS = frozenset({"congestion", "hold", "ack", "stop"})


@dataclass(frozen=True)
class Signal:
    """One request to change the run-control state, pushed by any layer."""

    source: str                 # client | store | operator | egress_guard | runner
    kind: str                   # congestion | hold | ack | stop
    reason: str | None = None
    until: float | None = None  # hold: monotonic deadline
    event_id: str | None = None # event that caused the signal
    stage: str | None = None    # stop: the stage that was running

    def __post_init__(self) -> None:
        """Refuse an unknown kind, a hold without ``until`` and a stop without a reason."""
        if self.kind not in SIGNAL_KINDS:
            raise ValueError(f"unknown signal kind: {self.kind!r}")
        if self.kind == "hold" and self.until is None:
            raise ValueError("a hold signal needs until")
        if self.kind == "stop" and not self.reason:
            raise ValueError("a stop signal needs a reason")


class ControlPort(Protocol):
    """What a layer needs of run control: read the state and push signals."""

    def snapshot(self) -> ControlState:
        """Current run-control state."""
        ...

    def push(self, signal: Signal) -> None:
        """Hand a signal to the run-control writer."""
        ...


def parse_retry_after(value: str | None, *, now_wall: float | None = None) -> float | None:
    """Seconds to wait from a Retry-After value: delay-seconds or HTTP-date.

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
