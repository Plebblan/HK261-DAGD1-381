"""Orchestrator skeleton (DR43, in-depth §11.1): stubs abort cleanly with a complete export."""

import json

import pytest

from src.client import egress_guard
from src.common.control import Signal
from src.pipeline import PipelineError, PipelineRunner, RunContext, StageResult
from src.pipeline.stages import STAGE_REGISTRY, _lazy
from src.store import Store, StoreWriter, contracts

HASHES = {"config": "c", "allowlist": "a", "families_yaml": "f"}


@pytest.fixture
def ctx(tmp_path):
    store = Store(tmp_path / "store.db")
    context = RunContext(run_id="r-1", target_id="t", run_dir=tmp_path / "r-1", store=store, seed_id="seed",
                         hashes=HASHES, runs_root=tmp_path / "runs", config={"budgets": {"rate_per_second": 4}})
    yield context
    store.close()


def _manifest(outcome):
    return json.loads((outcome.exports / "run.json").read_text(encoding="utf-8"))


def test_unbuilt_stage_aborts_with_reason_and_complete_export(ctx):
    # Every stage that runs by default is built, so point one at a module that does not exist.
    registry = dict(STAGE_REGISTRY, allowlist=_lazy("allowlist", "src.no_such_module.stage:stage_x", ""))
    outcome = PipelineRunner(ctx, registry=registry).run(from_stage="allowlist", to_stage="probe")
    assert outcome.status == "aborted" and outcome.export_error is None
    assert outcome.abort["reason"] == "stage_not_implemented" and outcome.abort["stage"] == "allowlist"
    manifest = _manifest(outcome)
    contracts.validate("run", manifest)
    assert manifest["abort"]["reason"] == "stage_not_implemented"
    assert manifest["control_summary"]["final_level"] == "stopped"
    control_log = [json.loads(line) for line in (outcome.exports / "control.jsonl").read_text(encoding="utf-8").splitlines()]
    assert [entry["reason"] for entry in control_log] == ["stage_not_implemented"]
    assert control_log[0]["seq"] == manifest["abort"]["control_seq"]
    assert not egress_guard.is_active()


def test_only_requested_range_runs_and_ends_ok(ctx):
    registry = dict(STAGE_REGISTRY)
    calls = []
    for name in ("ingest", "analyze"):
        registry[name] = lambda c, name=name: calls.append(name) or StageResult(name)
    outcome = PipelineRunner(ctx, registry=registry).run(from_stage="ingest", to_stage="analyze")
    assert outcome.status == "ok" and calls == ["ingest", "analyze"]
    assert [r.status for r in outcome.results] == ["ok", "skipped", "ok"]  # crawl skipped: crawler disabled
    assert "abort" not in _manifest(outcome)


def test_stage_error_aborts(ctx):
    registry = dict(STAGE_REGISTRY, ingest=lambda c: 1 / 0)
    outcome = PipelineRunner(ctx, registry=registry).run(to_stage="ingest")
    assert outcome.abort["reason"] == "stage_error"


def test_egress_violation_in_a_stage_aborts(ctx):
    def leaky(c):
        import socket
        socket.create_connection(("127.0.0.1", 9), timeout=0.2)
    registry = dict(STAGE_REGISTRY, ingest=leaky)
    outcome = PipelineRunner(ctx, registry=registry).run(to_stage="ingest")
    assert outcome.abort["reason"] == "egress_violation"
    assert _manifest(outcome)["queue_stats"]["egress_violations"] == 1


def test_stop_between_stages_skips_the_rest(ctx):
    registry = dict(STAGE_REGISTRY)
    calls = []

    def first(c):
        calls.append("ingest")
        c.control.push(Signal("operator", "stop", "kill_switch", stage="ingest"))
        return StageResult("ingest")

    registry["ingest"] = first
    registry["analyze"] = lambda c: calls.append("analyze") or StageResult("analyze")
    outcome = PipelineRunner(ctx, registry=registry).run(to_stage="analyze")
    assert calls == ["ingest"] and outcome.abort["reason"] == "kill_switch"


def test_kill_file_stops_the_run(ctx, tmp_path):
    kill = tmp_path / "KILL"
    kill.write_text("stop")
    ctx.config = {**ctx.config, "run_control": {"kill_file": str(kill)}}
    registry = dict(STAGE_REGISTRY)

    def wait_for_stop(c):
        import time
        deadline = time.monotonic() + 3
        while not c.control.snapshot().stopped and time.monotonic() < deadline:
            time.sleep(0.05)
        return StageResult("ingest")

    registry["ingest"] = wait_for_stop
    outcome = PipelineRunner(ctx, registry=registry).run(to_stage="analyze")
    assert outcome.abort["reason"] == "kill_switch"


def test_writer_is_drained_and_stats_recorded(ctx):
    ctx.writer = StoreWriter(ctx.store, run_id="r-1")
    registry = dict(STAGE_REGISTRY, ingest=lambda c: StageResult("ingest"))
    outcome = PipelineRunner(ctx, registry=registry).run(to_stage="ingest")
    assert outcome.status == "ok" and "write_failures" in _manifest(outcome)["queue_stats"]


def test_bad_stage_selection(ctx):
    runner = PipelineRunner(ctx)
    with pytest.raises(PipelineError):
        runner.run(from_stage="nope")
    with pytest.raises(PipelineError):
        runner.run(from_stage="probe", to_stage="ingest")


def test_missing_seed_is_reported_as_export_error(ctx):
    ctx.seed_id = None
    outcome = PipelineRunner(ctx).run(to_stage="ingest")
    assert outcome.exports is None and "seed_id" in outcome.export_error
