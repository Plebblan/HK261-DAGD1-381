"""Run control: kill switch and AIMD throttle, one state with one writer.

Modules push :class:`Signal` values; only :class:`RunControl` changes the
state. ``stopped`` latches. The rate goes down on a congestion signal
(multiplicative decrease) and up only here, after a quiet period (additive
increase); Retry-After adds a hold that can only slow sending. Every change is
handed to ``sink`` (store table ``control_events``, exported as
``control.jsonl``).
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Any, Callable, Mapping

from src.common.control import ControlPort, ControlState, Level, Signal


@dataclass(frozen=True)
class RunControlConfig:
    """Throttle settings of a run, read from ``run_control`` in the configuration."""

    rate_max: float = 10.0              # ceiling rate, requests per second
    rate_min: float = 0.5               # floor rate; congestion at the floor counts toward a stop
    beta: float = 0.5                   # factor applied to the rate on each congestion signal
    increase_step_rps: float = 1.0      # rate added per increase step
    increase_interval_s: float = 10.0   # time between increase steps
    quiet_period_s: float = 30.0        # time without congestion or hold before the rate rises
    consecutive_floor_signals: int = 5  # congestion signals at the floor that stop the run
    max_retry_after_s: float = 300.0    # a longer Retry-After stops the run instead of holding

    def __post_init__(self) -> None:
        """Refuse settings that would make the throttle meaningless."""
        if not 0 < self.rate_min <= self.rate_max:
            raise ValueError("run_control needs 0 < rate_min <= rate_max")
        if not 0 < self.beta < 1:
            raise ValueError("run_control.beta must be in (0, 1)")
        if self.increase_step_rps <= 0 or self.increase_interval_s <= 0 or self.quiet_period_s < 0:
            raise ValueError("run_control increase values must be positive")
        if self.consecutive_floor_signals < 1 or self.max_retry_after_s <= 0:
            raise ValueError("run_control floor and Retry-After cap must be positive")

    @classmethod
    def from_config(cls, config: Mapping[str, Any]) -> "RunControlConfig":
        """Read ``run_control`` from config.yaml; ``rate_max`` defaults to ``budgets.rate_per_second``."""
        section = dict(config.get("run_control") or {})
        rate_max = section.get("rate_max")
        if rate_max is None:
            rate_max = (config.get("budgets") or {}).get("rate_per_second") or cls.rate_max
        known = {name for name in cls.__dataclass_fields__}
        values = {key: section[key] for key in known & set(section) if section[key] is not None}
        values["rate_max"] = float(rate_max)
        return cls(**values)


Sink = Callable[[dict[str, Any]], None]   # receives one record per state change


def _wall() -> str:
    """Current UTC time, ISO-8601 with milliseconds and ``Z``."""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class RunControl(ControlPort):
    """The only writer of the run-control state."""

    def __init__(self, config: RunControlConfig | None = None, *, sink: Sink | None = None,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self.config = config or RunControlConfig()
        self._sink = sink
        self._clock = clock
        self._lock = threading.Lock()
        now = clock()
        self._state = ControlState(Level.NORMAL, self.config.rate_max, self.config.rate_max, None, 0, None, now)
        self._last_congestion: float | None = None       # time of the last congestion signal
        self._last_increase = now                        # time the last increase step was due
        self._last_store_decrease: float | None = None   # time of the last decrease caused by the store
        self._floor_count = 0                            # congestion signals in a row at the floor rate
        self._throttled_since: float | None = None       # start of the current throttled period
        self._seconds_throttled = 0.0                    # total of the finished throttled periods
        self._decreases = 0
        self._holds = 0
        self._min_rate: float | None = None              # lowest rate reached
        self._resent_steps = 0                           # steps re-sent after a 429
        self._abort: dict[str, Any] | None = None        # run.json ``abort`` once stopped

    # --- reading -----------------------------------------------------------------
    def snapshot(self) -> ControlState:
        """Current state, after any additive increase that has come due."""
        with self._lock:
            self._advance(self._clock())
            return self._state

    def summary(self) -> dict[str, Any]:
        """``run.json`` ``control_summary``."""
        with self._lock:
            now = self._clock()
            self._advance(now)
            throttled = self._seconds_throttled + (now - self._throttled_since if self._throttled_since is not None else 0.0)
            return {
                "decreases": self._decreases,
                "holds": self._holds,
                "seconds_throttled": round(throttled, 3),
                "min_rate": self._min_rate,
                "final_level": self._state.level.value,
                "resent_steps": self._resent_steps,
            }

    @property
    def abort(self) -> dict[str, Any] | None:
        """``run.json`` ``abort`` once the run is stopped."""
        with self._lock:
            return dict(self._abort) if self._abort else None

    def note_resent(self) -> None:
        """A step was re-sent after a 429; counted in ``control_summary.resent_steps``."""
        with self._lock:
            self._resent_steps += 1

    # --- writing -----------------------------------------------------------------
    def push(self, signal: Signal) -> None:
        """Apply one signal; nothing changes once the run is stopped."""
        with self._lock:
            now = self._clock()
            self._advance(now)
            if self._state.stopped:
                return  # stopped latches; nothing leaves it
            if signal.kind == "stop":
                self._stop(signal, signal.reason or "stop", now)
            elif signal.kind == "hold":
                self._hold(signal, now)
            elif signal.kind == "congestion":
                self._congestion(signal, now)
            else:  # ack: input for additive increase only
                self._floor_count = 0

    def _stop(self, signal: Signal, reason: str, now: float) -> None:
        """Latch STOPPED and record the abort."""
        new = replace(self._state, level=Level.STOPPED, seq=self._state.seq + 1, reason=reason, since=now)
        self._change(new, signal, now)
        self._abort = {"reason": reason, "stage": signal.stage, "at": _wall(), "control_seq": new.seq}

    def _hold(self, signal: Signal, now: float) -> None:
        """Extend the hold to ``signal.until``; a hold past the cap stops the run instead."""
        assert signal.until is not None
        if signal.until - now > self.config.max_retry_after_s:
            self._stop(Signal(signal.source, "stop", "retry_after_exceeds_cap", event_id=signal.event_id), "retry_after_exceeds_cap", now)
            return
        current = self._state.hold_until
        if current is not None and current >= signal.until:
            return
        self._holds += 1
        self._change(replace(self._state, hold_until=signal.until, seq=self._state.seq + 1,
                             reason=signal.reason or "retry_after", since=now), signal, now)

    def _congestion(self, signal: Signal, now: float) -> None:
        """Multiplicative decrease; repeated congestion at the floor stops the run."""
        state = self._state
        if signal.source == "store":
            # Store pressure is coalesced to one decrease per send interval.
            if self._last_store_decrease is not None and now - self._last_store_decrease < 1.0 / state.rate:
                return
            self._last_store_decrease = now
        self._last_congestion = now
        if state.rate <= self.config.rate_min:
            self._floor_count += 1
            if self._floor_count >= self.config.consecutive_floor_signals:
                self._stop(Signal(signal.source, "stop", "target_unresponsive", event_id=signal.event_id), "target_unresponsive", now)
            return
        rate = max(self.config.rate_min, state.rate * self.config.beta)
        self._decreases += 1
        self._min_rate = rate if self._min_rate is None else min(self._min_rate, rate)
        level = Level.THROTTLED if rate < self.config.rate_max else Level.NORMAL
        self._change(replace(state, level=level, rate=rate, seq=state.seq + 1,
                             reason=signal.reason or "congestion", since=now), signal, now)

    def _advance(self, now: float) -> None:
        """Additive increase, only after a quiet period counted from the end of any hold."""
        state = self._state
        if state.level is not Level.THROTTLED:
            return
        quiet_from = max(self._last_congestion or state.since, state.hold_until or 0.0)
        if now - quiet_from < self.config.quiet_period_s:
            return
        interval = self.config.increase_interval_s
        if self._last_increase > quiet_from:          # already increasing: one step per interval elapsed
            steps = int((now - self._last_increase) // interval)
            if steps < 1:
                return
            self._last_increase += steps * interval
        else:                                         # first step at the end of the quiet period
            steps = 1 + int((now - quiet_from - self.config.quiet_period_s) // interval)
            self._last_increase = quiet_from + self.config.quiet_period_s + (steps - 1) * interval
        rate = min(self.config.rate_max, state.rate + steps * self.config.increase_step_rps)
        level = Level.NORMAL if rate >= self.config.rate_max else Level.THROTTLED
        self._change(replace(state, level=level, rate=rate, seq=state.seq + 1, reason="additive_increase", since=now),
                     Signal("run_control", "ack", "additive_increase"), now)

    def _change(self, new: ControlState, signal: Signal, now: float) -> None:
        """Install the new state, keep the throttled-time total and hand the change to the sink."""
        old = self._state
        if old.level is Level.THROTTLED and new.level is not Level.THROTTLED and self._throttled_since is not None:
            self._seconds_throttled += now - self._throttled_since
            self._throttled_since = None
        if new.level is Level.THROTTLED and self._throttled_since is None:
            self._throttled_since = now
        self._state = new
        if self._sink is not None:
            self._sink({
                "seq": new.seq,
                "ts": _wall(),
                "source": signal.source,
                "signal": signal.kind,
                "reason": new.reason,
                "event_id": signal.event_id,
                "stage": signal.stage,
                "old": {"level": old.level.value, "rate": old.rate, "hold_s": _remaining(old.hold_until, now)},
                "new": {"level": new.level.value, "rate": new.rate, "hold_s": _remaining(new.hold_until, now)},
            })


def _remaining(until: float | None, now: float) -> float | None:
    """Seconds left until ``until``, never negative; None when there is no hold."""
    return None if until is None else round(max(0.0, until - now), 3)
