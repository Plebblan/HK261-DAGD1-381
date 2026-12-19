"""Store and exports against the frozen contracts 1.x (DR41, DR43, Q-50).

The examples in docs/Contracts/examples are loaded into a real Store, exported,
and compared field by field with the originals; every exported record is
validated against its JSON Schema.
"""

from __future__ import annotations

import copy
import json
import re
import sqlite3
from pathlib import Path

import pytest
import yaml

from src.store import ContractViolation, Store, export_dir, export_run
from src.store import contracts

ROOT = Path(__file__).resolve().parents[2]
EXAMPLES = ROOT / "docs" / "Contracts" / "examples"
_STORE_ONLY = {"schema", "schema_version", "response_complete", "status", "response_redacted"}


def _jsonl(name: str) -> list[dict]:
    return [json.loads(line) for line in (EXAMPLES / name).read_text(encoding="utf-8").splitlines() if line.strip()]


def _example_run() -> dict:
    return json.loads((EXAMPLES / "run.example.json").read_text(encoding="utf-8"))


def _aborted_example_run() -> dict:
    """run 1.1.0 example (DR43, Q-55)."""
    return json.loads((EXAMPLES / "run.aborted.example.json").read_text(encoding="utf-8"))


def _store_event(event: dict) -> tuple[dict, dict | None]:
    """Split a contract Event into the store's request row and response row."""
    row = {key: value for key, value in event.items() if key not in _STORE_ONLY}
    response = None
    if event["response_complete"]:
        response = {
            "event_id": event["event_id"],
            "ts": event["ts"],
            "status": event["status"],
            "response_redacted": event["response_redacted"]["body"],
            "response_hash": row.pop("response_hash"),
            "metadata": {"headers": event["response_redacted"]["headers"]},
        }
    return row, response


def _examples_with_events() -> tuple[list[dict], list[dict]]:
    """Example events plus one attack event for every example Finding that points elsewhere;
    example findings re-keyed to the deterministic id of README §6.1."""
    events = _jsonl("events.example.jsonl")
    findings = _jsonl("findings.example.jsonl")
    template = next(e for e in events if e["event_id"] == "e-s-0101-02")
    known = {e["event_id"] for e in events}
    for finding in findings:
        if finding["event_id"] in known:
            continue
        sequence_id, step_idx = finding["action_id"].rsplit(":", 1)
        extra = copy.deepcopy(template)
        extra.update(event_id=finding["event_id"], sequence_id=sequence_id, step_idx=int(step_idx), action_id=finding["action_id"])
        events.append(extra)
        known.add(finding["event_id"])
    renamed = {
        f["finding_id"]: contracts.finding_id(f["run_id"], f["event_id"], f["finding_class"], f["secondary_class"])
        for f in findings
    }
    for f in findings:
        f["finding_id"] = renamed[f["finding_id"]]
        f["primary_finding_id"] = renamed.get(f["primary_finding_id"]) if f["primary_finding_id"] else None
        f["linked_secondary_findings"] = [renamed[x] for x in f["linked_secondary_findings"]]
    return events, findings


@pytest.fixture
def store(tmp_path):
    with Store(tmp_path / "evidence.db") as evidence:
        yield evidence


def _load_example_run(store: Store) -> tuple[list[dict], list[dict], dict]:
    run = _example_run()
    events, findings = _examples_with_events()
    store.create_run(
        run_id=run["run_id"], target=run["target"], started_at=run["started_at"], seed_id=run["seed_id"],
        isolation_mode=run["isolation_mode"], policy_source=run["policy_source"], crawler=run["crawler"],
        hashes=run["hashes"], model_version=run["model_version"],
    )
    rows = [_store_event(event) for event in events]
    store.append_events([row for row, _ in rows])
    store.append_responses([response for _, response in rows if response])
    for finding in findings:
        store.put_finding(finding)
    store.add_run_counters(run_id=run["run_id"], counters={
        "skipped_by_config": 2, "unplanted_operations": 4, "expectation_missing_by_oracle.differential_authorization": 1,
    })
    return events, findings, run


# --- the contract files themselves ------------------------------------------------

def test_pinned_versions_match_vocab_and_families_yaml():
    vocab = yaml.safe_load((ROOT / "docs/Contracts/vocab.yaml").read_text(encoding="utf-8"))
    families = yaml.safe_load((ROOT / "docs/Taxonomy/families.yaml").read_text(encoding="utf-8"))
    assert contracts.CONTRACT_VERSIONS["vocab"] == vocab["schema_version"]
    assert contracts.CONTRACT_VERSIONS["families_schema"] == vocab["families_schema"] == str(families["schema_version"])
    assert contracts.CONTRACT_VERSIONS == _aborted_example_run()["contracts"]


def test_closed_vocabularies_match_vocab_yaml():
    closed = yaml.safe_load((ROOT / "docs/Contracts/vocab.yaml").read_text(encoding="utf-8"))["closed"]
    assert set(closed["origin"]) == contracts.ORIGINS
    assert set(closed["step_role"]) == contracts.STEP_ROLES
    assert set(closed["gateway_verdict"]) == contracts.GATEWAY_VERDICTS
    assert set(closed["isolation_mode"]) == contracts.ISOLATION_MODES
    assert set(closed["policy_source"]) == contracts.POLICY_SOURCES
    assert set(closed["run_status"]) == contracts.RUN_STATUSES
    assert set(closed["finding_class"]) == contracts.FINDING_CLASSES
    assert tuple(closed["verdict"]) == contracts.VERDICTS
    assert tuple(closed["no_verdict_reason"]) == contracts.NO_VERDICT_REASONS
    assert tuple(closed["oracle_type"]) == contracts.ORACLE_TYPES


def test_examples_validate_against_schemas():
    contracts.validate("run", _example_run())
    contracts.validate("run", _aborted_example_run())
    for event in _jsonl("events.example.jsonl"):
        contracts.validate("event", event)
    for finding in _jsonl("findings.example.jsonl"):
        contracts.validate("finding", finding)



def test_contract_files_have_stable_names_and_pinned_versions():
    """README §9.1: no version in a file name; the version inside each file equals the pin."""
    folder = ROOT / "docs" / "Contracts"
    assert not [p.name for p in folder.iterdir() if re.search(r"\d+\.\d+\.\d+", p.name)]
    for kind in ("run", "event", "finding"):
        schema = json.loads(contracts.schema_path(kind).read_text(encoding="utf-8"))
        assert contracts.file_version(schema, kind) == contracts.CONTRACT_VERSIONS[kind]
        assert re.match(schema["properties"]["schema_version"]["pattern"], contracts.CONTRACT_VERSIONS[kind])


def test_loader_refuses_a_file_that_does_not_match_the_pin(monkeypatch):
    contracts._validator.cache_clear()
    monkeypatch.setitem(contracts.CONTRACT_VERSIONS, "event", "9.9.9")
    with pytest.raises(ContractViolation, match="pins 9.9.9"):
        contracts.validate("event", _jsonl("events.example.jsonl")[0])
    contracts._validator.cache_clear()


def test_older_1x_records_still_validate():
    """README §9: backward-transitive inside major 1 (1.1.1 fix): 1.0.0 records pass the current schemas."""
    run = _example_run() | {"schema_version": "1.0.0"}
    run["contracts"] = run["contracts"] | {"bundle": "1.0.0", "run": "1.0.0", "event": "1.0.0", "finding": "1.0.0", "vocab": "1.0.0"}
    contracts.validate("run", run)
    aborted_1_0 = {k: v for k, v in run.items() if k not in ("abort", "control_summary")} | {"status": "aborted"}
    contracts.validate("run", aborted_1_0)  # abort is required only from 1.1.0 on
    with pytest.raises(ContractViolation, match="abort"):
        contracts.validate("run", aborted_1_0 | {"schema_version": "1.1.1"})
    for event in _jsonl("events.example.jsonl"):
        contracts.validate("event", event | {"schema_version": "1.0.0"})
    for finding in _jsonl("findings.example.jsonl"):
        contracts.validate("finding", finding | {"schema_version": "1.0.0", "contracts_version": "1.0.0"})
    with pytest.raises(ContractViolation):
        contracts.validate("event", _jsonl("events.example.jsonl")[0] | {"schema_version": "2.0.0"})

# --- round trip -------------------------------------------------------------------

def test_examples_round_trip_through_store_and_export(store, tmp_path):
    events, findings, run = _load_example_run(store)
    store.finish_run(run_id=run["run_id"], status="ok", stats={"dropped": 0})

    folder = export_run(store, run_id=run["run_id"], runs_root=tmp_path / "runs")

    assert folder == tmp_path / "runs" / "crapi" / run["run_id"] / "exports"
    assert sorted(p.name for p in folder.iterdir()) == ["control.jsonl", "events.jsonl", "findings.jsonl", "run.json"]
    exported_events = [json.loads(line) for line in (folder / "events.jsonl").read_text(encoding="utf-8").splitlines()]
    exported_findings = [json.loads(line) for line in (folder / "findings.jsonl").read_text(encoding="utf-8").splitlines()]
    manifest = json.loads((folder / "run.json").read_text(encoding="utf-8"))

    for event in exported_events:
        contracts.validate("event", event)
    assert [{k: v for k, v in e.items() if k != "metadata"} for e in exported_events] == events
    assert exported_findings == findings
    contracts.validate("run", manifest)

    counts = manifest["counts"]
    assert counts["events_by_origin"] == {"system": len(events) - 1, "crawler": 0, "import": 1}
    assert counts["blocked"] == 1 and counts["forwarded"] == len(events) - 2 and counts["dry_run"] == 0
    assert counts["no_verdict"] == {"not_forwarded": 1, "incomplete": 0, "actor_unavailable": 0, "invalid_request": 0}
    primaries = [f for f in findings if f["finding_class"] == "primary"]
    assert counts["judged"] == {v: sum(f["verdict"] == v for f in primaries) for v in ("violation", "safe", "needs_review")}
    assert counts["expectation_missing_by_oracle"] == {"differential_authorization": 1, "property_policy_diff": 0, "state_invariant": 0}
    assert (counts["skipped_by_config"], counts["unplanted_operations"]) == (2, 4)
    for key in ("run_id", "target", "seed_id", "isolation_mode", "policy_source", "crawler", "hashes", "model_version"):
        assert manifest[key] == run[key]
    assert manifest["contracts"] == contracts.CONTRACT_VERSIONS
    assert manifest["status"] == "ok" and manifest["finished_at"] and "abort" not in manifest
    assert all(f["seed"] == manifest["seed_id"] for f in exported_findings)


def test_rejudging_replaces_finding_under_same_id(store):
    _, findings, run = _load_example_run(store)
    changed = dict(findings[0], verdict="needs_review", review_reason="likely_violation")
    changed["expectation"] = dict(changed["expectation"], tag="mined")
    store.put_finding(changed)
    stored = store.list_findings(run_id=run["run_id"])
    assert len(stored) == len(findings)
    assert stored[0]["verdict"] == "needs_review"


# --- write-time checks ------------------------------------------------------------

def _system(**overrides):
    event = {
        "event_id": "e-1", "run_id": "r-1", "origin": "system", "sequence_id": "s-1", "step_idx": 2,
        "step_role": "attack", "actor": "user_b", "method": "GET", "host": "h", "path": "/x",
        "gateway_verdict": "forwarded", "valid_request": True, "request_fingerprint": "fp",
    }
    event.update(overrides)
    return event


def test_system_event_gets_action_id_and_needs_step_role(store):
    store.create_run(run_id="r-1", target="t", seed_id="seed")
    store.append_events([_system()])
    assert next(store.get_events(run_id="r-1"))["action_id"] == "s-1:2"
    for bad in (
        _system(event_id="e-2", step_role=None),
        _system(event_id="e-3", step_role="control"),
        _system(event_id="e-4", sequence_id=None),
        _system(event_id="e-5", action_id="s-1:9"),
        _system(event_id="e-6", valid_request=None),
    ):
        with pytest.raises(ValueError):
            store.append_events([bad])


@pytest.mark.parametrize("overrides", [
    {"origin": "runtrace"},
    {"origin": "import", "step_role": "attack"},
    {"origin": "crawler", "action_id": "s:1"},
    {"gateway_verdict": "tunneled"},
])
def test_closed_vocabulary_rejected_at_write(store, overrides):
    store.create_run(run_id="r-1", target="t")
    event = {"event_id": "e-x", "run_id": "r-1", "origin": "import", "gateway_verdict": "imported", **overrides}
    with pytest.raises(ValueError):
        store.append_events([event])


@pytest.mark.parametrize("legacy", ["case_id", "workflow_id", "tag"])
def test_lab_label_columns_are_gone(store, legacy):
    store.create_run(run_id="r-1", target="t")
    with pytest.raises(TypeError):
        store.append_events([{"event_id": "e-x", "run_id": "r-1", "origin": "import", legacy: "label"}])


def test_put_finding_requires_valid_record_and_deterministic_id(store):
    _, findings, _ = _load_example_run(store)
    with pytest.raises(ContractViolation):
        store.put_finding(dict(findings[0], finding_id="f-not-deterministic"))
    with pytest.raises(ContractViolation):
        store.put_finding(dict(findings[0], verdict="vulnerable"))
    broken = dict(findings[0])
    del broken["evidence_family"]
    with pytest.raises(ContractViolation):
        store.put_finding(broken)


def test_create_run_checks_closed_values(store):
    store.create_run(run_id="r-default", target="t")
    run = store.get_run(run_id="r-default")
    assert (run["isolation_mode"], run["policy_source"], run["status"]) == ("fresh_objects", "inferred", "running")
    assert run["crawler"] == {"enabled": False, "api_permission_discovery": False}
    assert run["contracts"] == contracts.CONTRACT_VERSIONS
    with pytest.raises(ValueError):
        store.create_run(run_id="r-2", target="t", isolation_mode="state_restoration")
    with pytest.raises(ValueError):
        store.create_run(run_id="r-3", target="t", policy_source="declared")
    with pytest.raises(ValueError):
        store.create_run(run_id="r-4", target="t", crawler={"enabled": False, "api_permission_discovery": True})
    with pytest.raises(TypeError):
        store.create_run(run_id="r-5", target="t", mode="runtrace_proxy")


def test_finish_run_uses_manifest_statuses_and_keeps_degraded(store):
    store.create_run(run_id="r-1", target="t")
    with pytest.raises(ValueError):
        store.finish_run(run_id="r-1", status="completed")
    store.mark_run_degraded(run_id="r-1")
    store.finish_run(run_id="r-1", status="ok")
    assert store.get_run(run_id="r-1")["status"] == "degraded"
    with pytest.raises(ValueError):
        store.finish_run(run_id="r-1", status="aborted")  # run 1.1.0: aborted needs abort
    store.finish_run(run_id="r-1", status="aborted",
                     abort={"reason": "kill_switch", "stage": "probe", "at": "2026-12-15T08:00:00Z", "control_seq": 3})
    run = store.get_run(run_id="r-1")
    assert run["status"] == "aborted" and run["abort"]["reason"] == "kill_switch"


def test_actor_sessions_store_session_and_source_label_only(store):
    store.create_run(run_id="r-1", target="t")
    store.record_actor_session(run_id="r-1", actor="user_a", session_id="sess-a", credential_source="env:USER_A_TOKEN")
    store.record_actor_session(run_id="r-1", actor="user_a", session_id="sess-a")
    assert store.list_actor_sessions(run_id="r-1") == [
        {"actor": "user_a", "session_id": "sess-a", "credential_source": "env:USER_A_TOKEN"}
    ]


def test_run_counters_accept_only_known_keys(store):
    store.create_run(run_id="r-1", target="t")
    store.add_run_counters(run_id="r-1", counters={"actor_unavailable": 1})
    store.add_run_counters(run_id="r-1", counters={"actor_unavailable": 2})
    assert store.get_run(run_id="r-1")["run_counters"] == {"actor_unavailable": 3}
    with pytest.raises(ValueError):
        store.add_run_counters(run_id="r-1", counters={"judged": 1})
    with pytest.raises(ValueError):
        store.add_run_counters(run_id="r-1", counters={"skipped_by_config": -1})


# --- export fails closed ----------------------------------------------------------

def test_export_refuses_unfinished_run_and_writes_nothing(store, tmp_path):
    _, _, run = _load_example_run(store)
    with pytest.raises(ContractViolation):
        export_run(store, run_id=run["run_id"], runs_root=tmp_path / "runs")
    assert not (tmp_path / "runs").exists()


def test_export_refuses_run_without_seed_or_required_hashes(store, tmp_path):
    store.create_run(run_id="r-1", target="t", hashes={"config": "c"})
    store.finish_run(run_id="r-1", status="ok")
    with pytest.raises(ContractViolation) as error:
        export_run(store, run_id="r-1", runs_root=tmp_path / "runs")
    assert "seed_id" in str(error.value) and "allowlist" in str(error.value)
    assert not (tmp_path / "runs").exists()


def test_export_refuses_event_that_breaks_the_schema(store, tmp_path):
    store.create_run(run_id="r-1", target="t", seed_id="seed", hashes={"config": "c", "allowlist": "a", "families_yaml": "f"})
    store.append_events([{"event_id": "e-1", "run_id": "r-1", "origin": "import", "gateway_verdict": "imported",
                          "method": "GET", "host": "h", "path": "/x", "valid_request": True, "request_fingerprint": "fp", "actor": "a"}])
    store.finish_run(run_id="r-1", status="ok")
    with pytest.raises(ContractViolation, match="valid_request"):
        export_run(store, run_id="r-1", runs_root=tmp_path / "runs")


def test_attack_step_filters_are_counted_in_readme_order(store, tmp_path):
    store.create_run(run_id="r-1", target="t", seed_id="seed", hashes={"config": "c", "allowlist": "a", "families_yaml": "f"})
    store.append_events([
        _system(event_id="e-blocked", step_idx=1, gateway_verdict="blocked", valid_request=False),
        _system(event_id="e-incomplete", step_idx=2),
        _system(event_id="e-invalid", step_idx=3, valid_request=False),
        _system(event_id="e-ok", step_idx=4),
        _system(event_id="e-baseline", step_idx=0, step_role="baseline", gateway_verdict="blocked"),
    ])
    store.append_responses([
        {"event_id": "e-invalid", "status": 400, "response_redacted": {}},
        {"event_id": "e-ok", "status": 403, "response_redacted": {}},
    ])
    store.add_run_counters(run_id="r-1", counters={"actor_unavailable": 1})
    store.finish_run(run_id="r-1", status="ok")
    manifest = json.loads((export_run(store, run_id="r-1", runs_root=tmp_path / "runs") / "run.json").read_text(encoding="utf-8"))
    assert manifest["counts"]["no_verdict"] == {"not_forwarded": 1, "incomplete": 1, "actor_unavailable": 1, "invalid_request": 1}
    assert manifest["counts"]["blocked"] == 2


@pytest.mark.parametrize("target,run_id", [("..", "r"), ("t", "../r"), ("a/b", "r"), ("", "r")])
def test_export_dir_rejects_unsafe_segments(tmp_path, target, run_id):
    with pytest.raises(ValueError):
        export_dir(tmp_path, target=target, run_id=run_id)


def test_store_refuses_pre_contract_schema(tmp_path):
    path = tmp_path / "old.db"
    with sqlite3.connect(path) as conn:
        conn.execute("CREATE TABLE schema_version (version INTEGER NOT NULL, applied_at TEXT NOT NULL)")
        conn.execute("INSERT INTO schema_version VALUES (3, '2026-12-01T00:00:00Z')")
    with pytest.raises(RuntimeError) as error:
        Store(path)
    assert "predates the contracts" in str(error.value.__cause__)


def test_export_refuses_lab_labels_in_event_metadata(store, tmp_path):
    store.create_run(run_id="r-1", target="t", seed_id="seed", hashes={"config": "c", "allowlist": "a", "families_yaml": "f"})
    store.append_events([{"event_id": "e-1", "run_id": "r-1", "origin": "import", "gateway_verdict": "imported", "actor": "a",
                          "method": "GET", "host": "h", "path": "/x", "request_fingerprint": "fp",
                          "metadata": {"lab": {"case_id": "AUTHZ-001"}}}])
    store.finish_run(run_id="r-1", status="ok")
    with pytest.raises(ContractViolation, match="lab labels"):
        export_run(store, run_id="r-1", runs_root=tmp_path / "runs")
    assert not (tmp_path / "runs").exists()


def test_aborted_run_exports_abort_control_summary_and_control_log(store, tmp_path):
    store.create_run(run_id="r-1", target="t", seed_id="seed", hashes={"config": "c", "allowlist": "a", "families_yaml": "f"})
    store.append_control_event(run_id="r-1", record={"seq": 1, "source": "operator", "signal": "stop", "reason": "kill_switch"})
    summary = {"decreases": 0, "holds": 0, "seconds_throttled": 0.0, "min_rate": None, "final_level": "stopped", "resent_steps": 0}
    abort = {"reason": "kill_switch", "stage": "probe", "at": "2026-12-15T08:00:00Z", "control_seq": 1}
    store.finish_run(run_id="r-1", status="aborted", abort=abort, control_summary=summary)
    folder = export_run(store, run_id="r-1", runs_root=tmp_path / "runs")
    manifest = json.loads((folder / "run.json").read_text(encoding="utf-8"))
    assert manifest["abort"] == abort and manifest["control_summary"] == summary
    assert [json.loads(line)["seq"] for line in (folder / "control.jsonl").read_text(encoding="utf-8").splitlines()] == [1]


def test_merge_event_metadata_adds_keys_only(store):
    store.create_run(run_id="r-1", target="t")
    store.append_events([_system()])
    store.merge_event_metadata(event_id="e-1", patch={"resent_as": "e-2"})
    assert next(store.get_events(run_id="r-1"))["metadata"]["resent_as"] == "e-2"
    with pytest.raises(ValueError):
        store.merge_event_metadata(event_id="e-1", patch={"resent_as": "e-3"})
