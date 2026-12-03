import importlib.util
import json
import sys
from pathlib import Path

import pytest

RUN_TRACE_PATH = (
    Path(__file__).resolve().parents[1]
    / "lab-apps/custom_1/cyber-range/run_trace.py"
)
SPEC = importlib.util.spec_from_file_location("custom_1_run_trace_flags", RUN_TRACE_PATH)
RUN_TRACE = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
sys.modules[SPEC.name] = RUN_TRACE
SPEC.loader.exec_module(RUN_TRACE)


@pytest.mark.parametrize("value", ["enabled", "ENABLED", "on", "true", "1", True])
def test_enabled_trace_mode(value):
    assert RUN_TRACE.trace_flag_mode({"id": "trace-test", "flags": value}) == "enabled"


@pytest.mark.parametrize("value", ["disabled", "DISABLED", "off", "false", "0", False, None])
def test_disabled_trace_mode(value):
    assert RUN_TRACE.trace_flag_mode({"id": "trace-test", "flags": value}) == "disabled"


def test_missing_trace_flag_defaults_to_disabled():
    assert RUN_TRACE.trace_flag_mode({"id": "legacy-trace"}) == "disabled"


def test_invalid_trace_flag_fails_fast():
    with pytest.raises(ValueError, match="use 'enabled' or 'disabled'"):
        RUN_TRACE.trace_flag_mode({"id": "trace-test", "flags": "maybe"})


def test_expected_flags_are_loaded_from_ground_truth():
    trace = {"id": "trace_td_01_ticket_lifecycle"}
    assert RUN_TRACE.expected_flags_for_trace(trace) == {
        "TD-01", "TD-03", "TD-04", "TD-05", "TD-06", "TD-07",
        "TD-08", "TD-09", "TD-10", "TD-11", "TD-12", "TD-15",
    }


def test_disabled_mode_requires_all_trace_flags_off(monkeypatch):
    monkeypatch.setattr(RUN_TRACE, "expected_flags_for_trace", lambda _trace: {"TD-01", "TD-03"})
    trace = {"id": "trace-test", "flags": "disabled"}
    state = RUN_TRACE.validate_target_flags(trace, {"enabled_flaws": []})
    assert state == {
        "mode": "disabled",
        "expected_flags": ["TD-01", "TD-03"],
        "active_flags": [],
    }


def test_disabled_mode_rejects_active_trace_flag(monkeypatch):
    monkeypatch.setattr(RUN_TRACE, "expected_flags_for_trace", lambda _trace: {"TD-01", "TD-03"})
    with pytest.raises(RuntimeError, match="flags=disabled"):
        RUN_TRACE.validate_target_flags(
            {"id": "trace-test", "flags": "disabled"},
            {"enabled_flaws": ["TD-01"]},
        )


def test_enabled_mode_accepts_single_selected_flaw(monkeypatch):
    monkeypatch.setattr(RUN_TRACE, "expected_flags_for_trace", lambda _trace: {"TD-01", "TD-03"})
    state = RUN_TRACE.validate_target_flags(
        {"id": "trace-test", "flags": "enabled"},
        {"enabled_flaws": ["TD-03"]},
    )
    assert state["mode"] == "enabled"
    assert state["active_flags"] == ["TD-03"]


def test_enabled_mode_rejects_patched_target(monkeypatch):
    monkeypatch.setattr(RUN_TRACE, "expected_flags_for_trace", lambda _trace: {"TD-01"})
    with pytest.raises(RuntimeError, match="expects at least one vulnerability"):
        RUN_TRACE.validate_target_flags(
            {"id": "trace-test", "flags": "enabled"},
            {"enabled_flaws": []},
        )


def test_flag_validation_happens_before_reset(tmp_path, monkeypatch):
    trace = {
        "id": "trace-test",
        "app": "tenantdesk",
        "flags": "enabled",
        "steps": [],
    }
    path = tmp_path / "trace.json"
    path.write_text(json.dumps(trace), encoding="utf-8")
    monkeypatch.setattr(RUN_TRACE, "expected_flags_for_trace", lambda _trace: {"TD-01"})
    calls = []

    def fake_http(_base, method, route, **kwargs):
        calls.append((method, route))
        if route == "/_lab/health":
            return 200, {"enabled_flaws": []}
        return 200, {"ok": True}

    monkeypatch.setattr(RUN_TRACE, "http", fake_http)
    with pytest.raises(SystemExit, match="expects at least one vulnerability"):
        RUN_TRACE.run_trace(path, direct=True, reset=True, verbose=False)
    assert calls == [("GET", "/_lab/health")]
