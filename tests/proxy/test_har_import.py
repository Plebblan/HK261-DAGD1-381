import hashlib
import json

import pytest

from src.proxy.har_import import HarImportError, import_har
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
    assert event["operation_id"] == "getItem"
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


def test_import_har_accepts_xml_and_uses_file_actor_fallback(store, tmp_path):
    har_path = tmp_path / "traffic.xml"
    har_path.write_text(
        """\
<log>
  <version>1.2</version>
  <entries>
    <entry>
      <request>
        <method>GET</method>
        <url>https://api.example.test/health</url>
      </request>
      <response>
        <status>200</status>
        <content>
          <mimeType>application/json</mimeType>
          <text>{"ok":true}</text>
        </content>
      </response>
    </entry>
  </entries>
</log>
""",
        encoding="utf-8",
    )

    result = import_har(
        har_path,
        store,
        run_id="har-import-run",
        actor="file-actor",
    )

    event = next(store.get_events(run_id="har-import-run"))
    assert result["source_format"] == "xml"
    assert event["actor"] == "file-actor"
    assert event["gateway_verdict"] == "imported"
    assert event["response_redacted"] == {"ok": True}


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
