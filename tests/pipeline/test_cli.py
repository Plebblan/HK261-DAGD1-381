"""Entry point (in-depth §11.3): runs from the start, stops at the first unbuilt stage."""

import json

import pytest

from src.cli import main
from src.pipeline.stages import STAGE_REGISTRY, _lazy
from src.store import contracts

SPEC = """\
openapi: 3.0.3
info: {title: t, version: "1"}
paths:
  /items:
    get:
      operationId: listItems
      responses: {"200": {description: ok}}
"""
CONFIG = """\
target_id: demo
target: {base_url: "http://127.0.0.1:8000"}
scope: {in_scope_hosts: ["127.0.0.1:8000"]}
undocumented_policy: block
"""
INVENTORY = """\
schema_version: "1.0.0"
target_id: demo
roles: [{name: member}]
actors:
  - label: alice
    role: member
    sessions: [{session_id: alice-1, credential: env:ALICE_PW}]
"""
HAR_ENTRY = {
    "startedDateTime": "2026-01-02T03:04:05Z",
    "request": {"method": "GET", "url": "http://127.0.0.1:8000/items", "headers": []},
    "response": {"status": 200, "headers": [{"name": "Content-Type", "value": "application/json"}],
                 "content": {"mimeType": "application/json", "text": "[]"}},
}


@pytest.fixture
def files(tmp_path):
    paths = {"config": tmp_path / "config.yaml", "openapi": tmp_path / "openapi.yaml",
             "inventory": tmp_path / "demo" / "inventory.yaml", "har": tmp_path / "a.har"}
    paths["config"].write_text(CONFIG, encoding="utf-8")
    paths["openapi"].write_text(SPEC, encoding="utf-8")
    paths["inventory"].parent.mkdir()   # the folder must be named after target_id
    paths["inventory"].write_text(INVENTORY, encoding="utf-8")
    paths["har"].write_text(json.dumps({"log": {"version": "1.2", "entries": [HAR_ENTRY]}}), encoding="utf-8")
    return paths


def _argv(files, tmp_path, *extra):
    return ["run", "--config", str(files["config"]), "--openapi", str(files["openapi"]),
            "--har", str(files["har"]), "--inventory", str(files["inventory"]),
            "--runs-root", str(tmp_path / "runs"), *extra]


def test_run_ingests_then_stops_at_first_unbuilt_stage_and_keeps_run_folder(files, tmp_path, capsys, monkeypatch):
    # Every stage that runs by default is built, so point one at a module that does not exist.
    monkeypatch.setitem(STAGE_REGISTRY, "allowlist", _lazy("allowlist", "src.no_such_module.stage:stage_x", ""))
    assert main(_argv(files, tmp_path, "--dry-run")) == 4
    (run_dir,) = [p for p in (tmp_path / "runs" / "demo").iterdir() if p.is_dir()]
    manifest = json.loads((run_dir / "exports" / "run.json").read_text(encoding="utf-8"))
    contracts.validate("run", manifest)
    assert manifest["status"] == "aborted"
    # ingest and analyze finish, crawl is skipped (crawler disabled), nothing after allowlist runs.
    assert manifest["abort"]["reason"] == "stage_not_implemented" and manifest["abort"]["stage"] == "allowlist"
    for name in ("config.snapshot.yaml", "allowlist.generated.json", "inputs.json", "artifacts/ingest_report.json",
                 "artifacts/operations.json", "artifacts/fields.json", "artifacts/deps.json",
                 "artifacts/flows.json"):
        assert (run_dir / name).is_file()
    report = json.loads((run_dir / "artifacts" / "ingest_report.json").read_text(encoding="utf-8"))
    assert report["totals"]["imported_count"] == 1
    operations = json.loads((run_dir / "artifacts" / "operations.json").read_text(encoding="utf-8"))["operations"]
    assert [(o["operation_id"], o["observed_in_har"]) for o in operations] == [("listItems", True)]
    assert not (run_dir / "artifacts" / "plant").exists()
    events = [json.loads(line) for line in (run_dir / "exports" / "events.jsonl").read_text(encoding="utf-8").splitlines()]
    assert [(e["origin"], e["gateway_verdict"], e["operation_id"]) for e in events] == [("import", "imported", "listItems")]
    assert "stage_not_implemented at stage allowlist" in capsys.readouterr().out


def test_run_without_har_is_valid(files, tmp_path):
    argv = [a for a in _argv(files, tmp_path, "--dry-run") if a not in ("--har", str(files["har"]))]
    assert main(argv) == 0


@pytest.mark.parametrize("broken", ["config", "openapi"])
def test_bad_input_is_a_usage_error(files, tmp_path, broken):
    files[broken].write_text("target_id: demo\n" if broken == "config" else "not: [an openapi", encoding="utf-8")
    assert main(_argv(files, tmp_path)) == 2
    assert not (tmp_path / "runs").exists()


def test_missing_file_is_a_usage_error(files, tmp_path):
    files["inventory"].unlink()
    assert main(_argv(files, tmp_path)) == 2


def test_lazy_stage_for_missing_module_is_not_implemented():
    stage = _lazy("x", "src.no_such_module.stage:stage_x", "")
    with pytest.raises(NotImplementedError):
        stage(None)


def test_lazy_stage_keeps_real_import_errors(tmp_path, monkeypatch):
    (tmp_path / "broken_mod.py").write_text("import no_such_dependency_xyz\n", encoding="utf-8")
    monkeypatch.syspath_prepend(str(tmp_path))
    stage = _lazy("x", "broken_mod:stage_x", "")
    with pytest.raises(ModuleNotFoundError):
        stage(None)


def test_ctrl_c_stops_the_run_cleanly_and_restores_the_handler(files, tmp_path, monkeypatch):
    """DR43: SIGINT pushes stop(kill_switch); the run ends with exports written."""
    import os
    import signal

    from src.pipeline.context import StageResult

    def interrupted_ingest(ctx):
        os.kill(os.getpid(), signal.SIGINT)
        return StageResult("ingest")

    monkeypatch.setitem(STAGE_REGISTRY, "ingest", interrupted_ingest)
    before = signal.getsignal(signal.SIGINT)
    assert main(_argv(files, tmp_path)) == 4
    (run_dir,) = [p for p in (tmp_path / "runs" / "demo").iterdir() if p.is_dir()]
    manifest = json.loads((run_dir / "exports" / "run.json").read_text(encoding="utf-8"))
    assert manifest["abort"]["reason"] == "kill_switch"
    assert signal.getsignal(signal.SIGINT) is before
