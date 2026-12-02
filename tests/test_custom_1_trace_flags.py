import importlib.util
import json
import sys
from pathlib import Path

import pytest

RUN_TRACE_PATH = (
    Path(__file__).resolve().parents[1]
    / "lab-apps/custom_1/cyber-range/run_trace.py"
)
SPEC = importlib.util.spec_from_file_location("custom_1_run_trace", RUN_TRACE_PATH)
RUN_TRACE = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
sys.modules[SPEC.name] = RUN_TRACE
SPEC.loader.exec_module(RUN_TRACE)


@pytest.mark.parametrize("value", ["enabled", "ENABLED", "on", "true", "1", True, None])
def test_enabled_trace_flag(value):
    assert RUN_TRACE.trace_flag_enabled({"id": "trace-test", "flags": value}) is True


@pytest.mark.parametrize("value", ["disabled", "DISABLED", "off", "false", "0", False])
def test_disabled_trace_flag(value):
    assert RUN_TRACE.trace_flag_enabled({"id": "trace-test", "flags": value}) is False


def test_missing_trace_flag_defaults_to_enabled():
    assert RUN_TRACE.trace_flag_enabled({"id": "legacy-trace"}) is True


def test_invalid_trace_flag_fails_fast():
    with pytest.raises(ValueError, match="use 'enabled' or 'disabled'"):
        RUN_TRACE.trace_flag_enabled({"id": "trace-test", "flags": "maybe"})


def test_disabled_trace_is_skipped_without_network_or_reset(tmp_path):
    trace = {
        "id": "disabled-trace",
        "app": "tenantdesk",
        "flags": "disabled",
        "steps": [{"id": "must-not-run", "dsl": "request"}],
    }
    path = tmp_path / "trace.json"
    path.write_text(json.dumps(trace), encoding="utf-8")

    result = RUN_TRACE.run_trace(path, verbose=False)

    assert result["skipped"] is True
    assert result["skip_reason"] == "trace_disabled"
    assert result["steps_total"] == 0
    assert result["failures"] == 0
