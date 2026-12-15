"""RunControl (DR43, in-depth §11.2): AIMD, holds, latching stop, logging."""

import pytest

from src.common.control import Level, Signal, parse_retry_after
from src.pipeline.run_control import RunControl, RunControlConfig


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def make(**overrides):
    clock, log = Clock(), []
    control = RunControl(RunControlConfig(**{"rate_max": 8.0, "rate_min": 0.5, **overrides}), sink=log.append, clock=clock)
    return control, clock, log


def congestion(source="client", event_id=None):
    return Signal(source, "congestion", "status_429", event_id=event_id)


def test_starts_at_rate_max_and_halves_on_congestion():
    control, _, log = make()
    assert control.snapshot().rate == 8.0 and control.snapshot().level is Level.NORMAL
    control.push(congestion(event_id="e-1"))
    state = control.snapshot()
    assert (state.rate, state.level, state.seq) == (4.0, Level.THROTTLED, 1)
    assert log[-1]["event_id"] == "e-1" and log[-1]["old"]["rate"] == 8.0 and log[-1]["new"]["rate"] == 4.0


def test_additive_increase_only_after_quiet_period_and_one_step_per_interval():
    control, clock, _ = make()
    control.push(congestion())
    clock.now += 29
    assert control.snapshot().rate == 4.0          # quiet period 30 s not over
    clock.now += 1
    assert control.snapshot().rate == 5.0
    clock.now += 5
    assert control.snapshot().rate == 5.0          # next step needs 10 s
    clock.now += 5
    assert control.snapshot().rate == 6.0
    clock.now += 20
    control.snapshot()
    assert control.snapshot().rate == 8.0 and control.snapshot().level is Level.NORMAL


def test_ack_never_raises_the_rate_by_itself():
    control, _, _ = make()
    control.push(congestion())
    for _ in range(50):
        control.push(Signal("client", "ack"))
    assert control.snapshot().rate == 4.0


def test_stop_latches_against_signals_and_timers():
    control, clock, log = make()
    control.push(Signal("operator", "stop", "kill_switch", stage="probe"))
    for signal in (Signal("client", "ack"), congestion(), Signal("client", "hold", until=clock.now + 5)):
        control.push(signal)
    clock.now += 10_000
    state = control.snapshot()
    assert state.stopped and state.reason == "kill_switch"
    assert control.abort["reason"] == "kill_switch" and control.abort["stage"] == "probe"
    assert control.abort["control_seq"] == state.seq
    assert [record["signal"] for record in log] == ["stop"]


def test_hold_extends_only_and_cap_stops_the_run():
    control, clock, _ = make()
    control.push(Signal("client", "hold", until=clock.now + 20))
    control.push(Signal("client", "hold", until=clock.now + 5))   # shorter hold never shortens
    assert control.snapshot().hold_until == clock.now + 20
    control.push(Signal("client", "hold", until=clock.now + 301))
    assert control.snapshot().stopped and control.abort["reason"] == "retry_after_exceeds_cap"


def test_quiet_period_counts_from_end_of_hold():
    control, clock, _ = make()
    control.push(congestion())
    control.push(Signal("client", "hold", until=clock.now + 100))
    clock.now += 120
    assert control.snapshot().rate == 4.0          # 20 s after the hold ended
    clock.now += 10
    assert control.snapshot().rate == 5.0


def test_persistent_congestion_at_floor_stops_the_run():
    control, _, _ = make(rate_max=1.0, rate_min=0.5, consecutive_floor_signals=5)
    control.push(congestion())                     # 1.0 -> 0.5
    for _ in range(4):
        control.push(congestion())
    assert not control.snapshot().stopped
    control.push(congestion())
    assert control.snapshot().stopped and control.abort["reason"] == "target_unresponsive"


def test_ack_resets_the_floor_counter():
    control, _, _ = make(rate_max=1.0, rate_min=0.5, consecutive_floor_signals=2)
    control.push(congestion())
    control.push(congestion())
    control.push(Signal("client", "ack"))
    control.push(congestion())
    assert not control.snapshot().stopped


def test_store_congestion_is_coalesced_per_send_interval():
    control, clock, _ = make()
    for _ in range(10):
        control.push(congestion(source="store"))
    assert control.snapshot().rate == 4.0
    clock.now += 0.25                              # 1/rate = 0.25 s at 4 req/s
    control.push(congestion(source="store"))
    assert control.snapshot().rate == 2.0


def test_summary_counts():
    control, clock, _ = make()
    control.push(congestion())
    control.push(Signal("client", "hold", until=clock.now + 3))
    control.note_resent()
    clock.now += 4
    summary = control.summary()
    assert summary == {"decreases": 1, "holds": 1, "seconds_throttled": 4.0, "min_rate": 4.0,
                       "final_level": "throttled", "resent_steps": 1}


def test_config_from_gateway_yaml():
    cfg = RunControlConfig.from_config({"budgets": {"rate_per_second": 3}, "run_control": {"beta": 0.7, "rate_max": None}})
    assert (cfg.rate_max, cfg.beta) == (3.0, 0.7)
    with pytest.raises(ValueError):
        RunControlConfig(rate_min=5, rate_max=1)


@pytest.mark.parametrize("value,expected", [("7", 7.0), ("0", 0.0), (None, None), ("soon", None)])
def test_retry_after_seconds(value, expected):
    assert parse_retry_after(value) == expected


def test_retry_after_http_date():
    # 2026-12-15T08:00:10Z is 10 s after "now".
    assert parse_retry_after("Tue, 15 Dec 2026 08:00:10 GMT", now_wall=1797321600.0) == pytest.approx(10.0)
    assert parse_retry_after("Tue, 15 Dec 2026 07:00:00 GMT", now_wall=1797321600.0) == 0.0
