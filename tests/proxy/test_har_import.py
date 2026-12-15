import hashlib
import json

import pytest

from src.proxy.har_import import HarImportError, import_har
from src.proxy.har_export import export_har
from src.store.store import Store


def _json_har(*entries):
    return {"log": {"version": "1.2", "entries": list(entries)}}


def _request_entry(*, actor="user-a"):
    request_body = json.dumps({"name": "sample", "password": "request-secret"})
    response_body = json.dumps({"id": "item-1", "token": "response-secret"})
    return {
        "_actor": actor,
        "_operationId": "getItem",
        "startedDateTime": "2026-01-02T03:04:05Z",
        "time": 12.5,
        "request": {
            "method": "POST",
            "url": "https://api.example.test/items?access_token=query-secret&view=full",
            "headers": [
                {"name": "Content-Type", "value": "application/json"},
                {"name": "Authorization", "value": "Bearer header-secret"},
            ],
            "cookies": [{"name": "session", "value": "cookie-secret"}],
            "postData": {"mimeType": "application/json", "text": request_body},
        },
        "response": {
            "status": 201,
            "headers": [{"name": "Content-Type", "value": "application/json"}],
            "cookies": [{"name": "session", "value": "response-cookie-secret"}],
            "content": {"mimeType": "application/json", "text": response_body},
        },
    }


@pytest.fixture
def store(tmp_path):
    with Store(tmp_path / "store.db") as evidence_store:
        evidence_store.create_run(run_id="har-import-run", target="test")
        yield evidence_store


def test_import_har_stores_historical_redacted_exchange(store, tmp_path):
    entry = _request_entry()
    request_body = entry["request"]["postData"]["text"].encode()
    response_body = entry["response"]["content"]["text"].encode()
    har_path = tmp_path / "traffic.har"
    har_path.write_text(json.dumps(_json_har(entry)), encoding="utf-8")

    result = import_har(
        har_path,
        store,
        run_id="har-import-run",
        actor="file-fallback",
    )

    event = next(store.get_events(run_id="har-import-run"))
    assert result["status"] == "imported"
    assert result["source_format"] == "json"
    assert result["entries"] == 1
    assert event["origin"] == "import"
    assert event["gateway_verdict"] == "imported"
    assert event["actor"] == "user-a"
    assert event["operation_id"] is None
    assert event["undocumented"] == 0
    assert event["source_file"] == str(har_path.resolve())
    assert event["raw_body_hash"] == hashlib.sha256(request_body).hexdigest()
    assert event["response_hash"] == hashlib.sha256(response_body).hexdigest()
    assert event["status"] == 201
    assert event["request_redacted"]["body"]["password"] == "[REDACTED]"
    assert event["request_redacted"]["headers"][1]["value"] == "[REDACTED]"
    assert event["request_redacted"]["cookies"] == "[REDACTED]"
    assert "query-secret" not in event["query"]
    assert event["response_redacted"]["token"] == "[REDACTED]"
    assert event["response_metadata"]["cookies"] == "[REDACTED]"


def test_import_har_is_idempotent_for_same_source(store, tmp_path):
    har_path = tmp_path / "traffic.json"
    har_path.write_text(json.dumps(_json_har(_request_entry())), encoding="utf-8")

    first = import_har(har_path, store, run_id="har-import-run")
    second = import_har(har_path, store, run_id="har-import-run")

    assert first["events_inserted"] == 1
    assert first["responses_inserted"] == 1
    assert second["events_inserted"] == 0
    assert second["responses_inserted"] == 0
    assert len(list(store.get_events(run_id="har-import-run"))) == 1


def test_import_har_rejects_xml_and_writes_nothing(store, tmp_path):
    """Q-52: HAR JSON is the only import format; XML HAR is deferred."""
    har_path = tmp_path / "traffic.har"
    har_path.write_text(
        "<log><version>1.2</version><entries><entry><request><method>GET</method>"
        "<url>https://api.example.test/health</url></request>"
        "<response><status>200</status></response></entry></entries></log>",
        encoding="utf-8",
    )

    with pytest.raises(HarImportError, match="expected HAR JSON"):
        import_har(har_path, store, run_id="har-import-run")

    assert list(store.get_events(run_id="har-import-run")) == []


def test_import_har_uses_file_actor_fallback_and_drops_extensions(store, tmp_path):
    """Lab labels are never stored (DR16) and an imported ``_fieldAccess`` never
    reaches the store, since only the system's own crawler trace is a D8 source
    (families.yaml D8, Q-34; audit L-1)."""
    entry = {
        "request": {"method": "GET", "url": "https://api.example.test/health", "headers": []},
        "response": {
            "status": 200,
            "headers": [],
            "content": {"mimeType": "application/json", "text": '{"ok":true}'},
        },
        "_fieldAccess": ["$.ok"],
        "_caseId": "fake-case",
        "_workflowId": "fake-workflow",
        "_sequenceId": "fake-sequence",
        "_stepIndex": 42,
        "_operationId": "fake-operation",
    }
    entry["request"]["_fieldAccess"] = ["$.ok"]
    har_path = tmp_path / "traffic.har"
    har_path.write_text(json.dumps(_json_har(entry)), encoding="utf-8")

    import_har(har_path, store, run_id="har-import-run", actor="file-actor")

    event = next(store.get_events(run_id="har-import-run"))
    assert event["actor"] == "file-actor"
    assert event["gateway_verdict"] == "imported"
    assert event["response_redacted"] == {"ok": True}
    assert event["case_id"] is None and event["workflow_id"] is None
    assert event["sequence_id"] is None and event["step_idx"] is None
    assert event["operation_id"] is None
    assert "field_access" not in (event.get("metadata") or {})
    assert "_fieldAccess" not in json.dumps(event, default=str)


def test_import_har_rejects_invalid_entry_before_writing_any_events(store, tmp_path):
    har_path = tmp_path / "invalid.json"
    har_path.write_text(
        json.dumps(_json_har(_request_entry(), {"response": {}})),
        encoding="utf-8",
    )

    with pytest.raises(HarImportError, match="entry 1 has no request"):
        import_har(har_path, store, run_id="har-import-run")

    assert list(store.get_events(run_id="har-import-run")) == []


def test_import_har_enforces_body_limit(store, tmp_path):
    entry = _request_entry()
    entry["request"]["postData"]["text"] = "x" * 32
    har_path = tmp_path / "large-body.json"
    har_path.write_text(json.dumps(_json_har(entry)), encoding="utf-8")

    with pytest.raises(HarImportError, match="body exceeds"):
        import_har(
            har_path,
            store,
            run_id="har-import-run",
            max_body_bytes=16,
        )

    assert list(store.get_events(run_id="har-import-run")) == []


@pytest.mark.parametrize("section", ["request", "response"])
def test_import_har_rejects_reserved_headers_without_partial_writes(store, tmp_path, section):
    first = _request_entry()
    second = _request_entry()
    second[section]["headers"].append({"name": "X-Lab-Case-Id", "value": "FAKE"})
    har_path = tmp_path / "reserved.json"
    har_path.write_text(json.dumps(_json_har(first, second)), encoding="utf-8")

    with pytest.raises(HarImportError, match="reserved x-lab-"):
        import_har(har_path, store, run_id="har-import-run")

    assert list(store.get_events(run_id="har-import-run")) == []


def test_import_har_drops_untrusted_labels_and_matches_operations(store, tmp_path):
    entry = _request_entry()
    entry.update({"_workflowId": "fake", "_sequenceId": "fake", "_stepIndex": 99, "_caseId": "fake"})
    entry["request"]["url"] = "https://api.example.test/items/special"
    har_path = tmp_path / "labels.json"
    har_path.write_text(json.dumps(_json_har(entry)), encoding="utf-8")
    operations = [
        {"method": "POST", "route_template": "/items/{id}", "operation_id": "generic"},
        {"method": "POST", "route_template": "/items/special", "operation_id": "special"},
    ]

    import_har(har_path, store, run_id="har-import-run", operations=operations)

    event = next(store.get_events(run_id="har-import-run"))
    assert (event["workflow_id"], event["sequence_id"], event["step_idx"], event["case_id"]) == (None, None, None, None)
    assert event["operation_id"] == "special"
    assert event["undocumented"] == 0


def test_import_har_operations_no_match_is_undocumented_and_omitted_is_unclassified(store, tmp_path):
    har_path = tmp_path / "unmatched.json"
    har_path.write_text(json.dumps(_json_har(_request_entry())), encoding="utf-8")
    import_har(har_path, store, run_id="har-import-run", operations=[])
    event = next(store.get_events(run_id="har-import-run"))
    assert event["operation_id"] is None and event["undocumented"] == 1

    other_path = tmp_path / "omitted.json"
    omitted = _request_entry()
    omitted["request"]["url"] = "https://api.example.test/other"
    other_path.write_text(json.dumps(_json_har(omitted)), encoding="utf-8")
    import_har(other_path, store, run_id="har-import-run")
    events = list(store.get_events(run_id="har-import-run"))
    assert events[-1]["operation_id"] is None and events[-1]["undocumented"] == 0


def test_export_har_omits_untrusted_label_extensions(store, tmp_path):
    store.append_event(
        event_id="export-event",
        run_id="har-import-run",
        actor="user-a",
        workflow_id="workflow",
        sequence_id="sequence",
        step_idx=7,
        operation_id="operation",
        case_id="case",
        method="GET",
        host="api.example.test",
        path="/items",
        gateway_verdict="forwarded",
    )
    output = export_har(store, run_id="har-import-run", path=tmp_path / "export.har")
    entry = json.loads(output.read_text(encoding="utf-8"))["log"]["entries"][0]
    assert not {"_caseId", "_workflowId", "_sequenceId", "_stepIndex", "_operationId"} & entry.keys()

def test_export_har_drops_lab_headers_so_import_har_succeeds(store, tmp_path):
    from src.proxy.har_export import export_har

    store.create_run(run_id="export-run", target="custom", mode="runtrace_proxy")
    store.append_event(
        event_id="ev-export-1",
        run_id="export-run",
        ts="2026-01-01T00:00:00Z",
        origin="runtrace",
        actor="actor-a",
        method="GET",
        host="127.0.0.1:8000",
        path="/items",
        gateway_verdict="forwarded",
        request_redacted={
            "headers": {
                "accept": "application/json",
                "x-lab-run-id": "export-run",
                "x-runtrace-actor": "actor-a",
            },
            "body": None,
        },
    )
    store.append_responses([{
        "event_id": "ev-export-1",
        "status": 200,
        "response_redacted": {"ok": True},
        "response_hash": hashlib.sha256(b'{"ok":true}').hexdigest(),
        "metadata": {
            "headers": {"content-type": "application/json", "x-lab-trace": "1", "x-runtrace-seq": "1"},
            "body_bytes": 11,
        },
    }])

    har_path = export_har(store, run_id="export-run", path=tmp_path / "exported.har")
    exported = json.loads(har_path.read_text(encoding="utf-8"))
    req_names = {h["name"].lower() for h in exported["log"]["entries"][0]["request"]["headers"]}
    resp_names = {h["name"].lower() for h in exported["log"]["entries"][0]["response"]["headers"]}
    assert not any(n.startswith(("x-lab-", "x-runtrace-")) for n in req_names)
    assert not any(n.startswith(("x-lab-", "x-runtrace-")) for n in resp_names)

    store.create_run(run_id="reimport-run", target="custom", mode="import")
    result = import_har(har_path, store, run_id="reimport-run")
    assert result["status"] == "imported"
    assert result["entries"] == 1
