import hashlib
import json
from pathlib import Path

import pytest

from src.ingest import (
    HarImportError,
    LabLabelError,
    OperationMatcher,
    import_har,
    parse_har_file,
)
from src.inventory import Inventory, load_inventory
from src.spec.loader import NormalizedOperation
from src.store.store import Store

ROOT = Path(__file__).resolve().parents[2]
RUN = "har-import-run"
BASE = "http://127.0.0.1:8001"


def tenantdesk():
    return load_inventory(ROOT / "config" / "tenantdesk" / "inventory.yaml")


def custom():
    return load_inventory(ROOT / "config" / "custom" / "inventory.yaml")


def op(op_id, method, route):
    return NormalizedOperation(operation_id=op_id, method=method, route_template=route)


def entry(method="GET", url=BASE + "/tickets", *, token=None, headers=(), body=None,
          status=200, response=None, cookies=(), **extra):
    hdrs = [{"name": n, "value": v} for n, v in headers]
    if token:
        hdrs.append({"name": "Authorization", "value": f"Bearer {token}"})
    request = {"method": method, "url": url, "headers": hdrs,
              "cookies": [{"name": n, "value": v} for n, v in cookies]}
    if body is not None:
        request["postData"] = {"mimeType": "application/json", "text": body}
    out = {
        "startedDateTime": "2026-01-02T03:04:05Z",
        "time": 12.5,
        "request": request,
        "response": {
            "status": status,
            "headers": [{"name": "Content-Type", "value": "application/json"}],
            "cookies": [],
            "content": {"mimeType": "application/json", "text": json.dumps(response if response is not None else {"ok": True})},
        },
    }
    out.update(extra)
    return out


def write_har(tmp_path, *entries, name="traffic.har"):
    path = tmp_path / name
    path.write_text(json.dumps({"log": {"version": "1.2", "entries": list(entries)}}), encoding="utf-8")
    return path


@pytest.fixture
def store(tmp_path):
    with Store(tmp_path / "store.db") as evidence_store:
        evidence_store.create_run(run_id=RUN, target="test")
        yield evidence_store


def events(store):
    return list(store.get_events(run_id=RUN))


def run(store, path, **kw):
    kw.setdefault("inventory", tenantdesk())
    return import_har(path, store, run_id=RUN, **kw)


# --------------------------------------------------------- core behaviour
def test_stores_redacted_exchange_attributed_by_inventory(store, tmp_path):
    body = json.dumps({"name": "sample", "password": "request-secret"})
    e = entry("POST", BASE + "/tickets?access_token=query-secret&view=full",
              token="tok_alice_1337_4", body=body, status=201,
              response={"id": 9, "token": "response-secret"},
              cookies=[("session", "cookie-secret")])
    path = write_har(tmp_path, e)
    result = run(store, path, operations=[op("createTicket", "POST", "/tickets")])

    ev = events(store)[0]
    assert result["status"] == "imported" and result["source_format"] == "json"
    assert (ev["origin"], ev["gateway_verdict"]) == ("import", "imported")
    assert ev["actor"] == "alice"
    assert ev["operation_id"] == "createTicket" and not ev["undocumented"]
    assert ev["source_file"] == str(path.resolve())
    assert ev["raw_body_hash"] == hashlib.sha256(body.encode()).hexdigest()  # hash before redaction
    assert ev["status"] == 201
    assert ev["request_redacted"]["body"]["password"] == "[REDACTED]"
    assert ev["request_redacted"]["cookies"] == "[REDACTED]"
    assert "query-secret" not in ev["query"]
    assert ev["response_redacted"]["token"] == "[REDACTED]"
    stored = json.dumps(ev, default=str)
    for secret in ("tok_alice_1337_4", "request-secret", "response-secret", "cookie-secret"):
        assert secret not in stored


def test_import_is_idempotent(store, tmp_path):
    path = write_har(tmp_path, entry(token="tok_alice_1_1"))
    first = run(store, path)
    second = run(store, path)
    assert (first["events_inserted"], first["responses_inserted"]) == (1, 1)
    assert (second["events_inserted"], second["responses_inserted"]) == (0, 0)
    assert len(events(store)) == 1


def test_idempotency_does_not_depend_on_inventory_state(store, tmp_path):
    path = write_har(tmp_path, entry(token="tok_alice_1_1"))
    run(store, path)
    blind = Inventory("tenantdesk", tenantdesk().hosts, ())  # cannot resolve alice's token
    assert run(store, path, inventory=blind)["events_inserted"] == 0


def test_xml_har_is_accepted_and_unauthenticated_stays_anonymous(store, tmp_path):
    path = tmp_path / "traffic.xml"
    path.write_text(
        "<log><version>1.2</version><entries><entry>"
        "<request><method>GET</method><url>http://127.0.0.1:8001/health</url></request>"
        "<response><status>200</status><content><mimeType>application/json</mimeType>"
        "<text>{\"ok\":true}</text></content></response>"
        "</entry></entries></log>",
        encoding="utf-8",
    )
    result = run(store, path, actor="alice")
    ev = events(store)[0]
    assert result["source_format"] == "xml"
    assert ev["actor"] == "anonymous"  # no credential: the file fallback must not relabel it
    assert ev["response_redacted"] == {"ok": True}


def test_invalid_entry_writes_nothing(store, tmp_path):
    path = write_har(tmp_path, entry(token="tok_alice_1_1"), {"response": {}})
    with pytest.raises(HarImportError, match="entry 1 has no request"):
        run(store, path)
    assert events(store) == []


def test_body_and_file_limits(store, tmp_path):
    big = entry("POST", body="x" * 32)
    path = write_har(tmp_path, big)
    with pytest.raises(HarImportError, match="body exceeds"):
        run(store, path, max_body_bytes=16)
    with pytest.raises(HarImportError, match="file limit"):
        run(store, path, max_file_bytes=64)
    with pytest.raises(HarImportError, match="entry limit"):
        run(store, write_har(tmp_path, entry(), entry(), name="two.har"), max_entries=1)
    with pytest.raises(HarImportError, match="unknown HAR format"):
        bad = tmp_path / "x.har"
        bad.write_text("not a har", encoding="utf-8")
        run(store, bad)
    assert events(store) == []


# -------------------------------------------------------- lab label rejection
def test_lab_header_rejects_the_whole_file(store, tmp_path):
    clean, dirty = entry(token="tok_alice_1_1"), entry(token="tok_alice_1_1", headers=[("X-Lab-Run-Id", "r-123456")])
    path = write_har(tmp_path, clean, dirty)
    with pytest.raises(LabLabelError) as err:
        run(store, path)
    assert "x-lab-run-id" in str(err.value) and "r-123456" not in str(err.value)
    assert events(store) == []


def test_lab_extension_fields_reject_the_file(store, tmp_path):
    for field in ("_actor", "_operationId", "_workflowId", "_caseId", "_stepIndex", "_expectedStatus"):
        path = write_har(tmp_path, entry(**{field: "anything"}), name=f"{field}.har")
        with pytest.raises(LabLabelError, match="lab-only"):
            run(store, path)
    assert events(store) == []


def test_lab_labels_in_response_headers_and_nested_request_are_rejected(store, tmp_path):
    e = entry()
    e["response"]["headers"].append({"name": "X-Lab-Case", "value": "c1"})
    with pytest.raises(LabLabelError):
        run(store, write_har(tmp_path, e, name="resp.har"))
    e2 = entry()
    e2["request"]["_actor"] = "alice"
    with pytest.raises(LabLabelError):
        run(store, write_har(tmp_path, e2, name="req.har"))


def test_browser_extension_fields_are_not_lab_labels(store, tmp_path):
    e = entry(token="tok_alice_1_1", _initiator={"type": "other"}, _priority="High", _resourceType="fetch")
    run(store, write_har(tmp_path, e))
    assert events(store)[0]["actor"] == "alice"


def test_actor_label_in_the_capture_is_not_trusted(store, tmp_path):
    # An _actor field is rejected outright, so attribution can only come from the inventory.
    with pytest.raises(LabLabelError):
        run(store, write_har(tmp_path, entry(token="tok_alice_1_1", _actor="gina")))


# ------------------------------------------------------------- attribution
def test_unknown_credential_is_unattributed_and_reported(store, tmp_path):
    path = write_har(tmp_path, entry(token="tok_mallory_1_1"), entry(token="tok_amy_1_1"), entry())
    result = run(store, path)
    ordered = sorted(events(store), key=lambda e: e["metadata"]["import_index"])
    assert [e["actor"] for e in ordered] == ["unknown", "amy", "anonymous"]
    assert result["report"]["unattributed"] == 1
    assert result["report"]["actors"] == {"amy": 1, "anonymous": 1, "unknown": 1}


def test_file_fallback_only_replaces_unknown(store, tmp_path):
    path = write_har(tmp_path, entry(token="tok_mallory_1_1"), entry(token="tok_amy_1_1"), entry())
    result = run(store, path, actor="alice")
    by_attr = {e["metadata"]["attribution"]: e["actor"] for e in events(store)}
    assert by_attr == {"file_fallback": "alice", "inventory": "amy", "anonymous": "anonymous"}
    assert result["report"]["unattributed"] == 0


def test_fallback_actor_must_exist_in_inventory(store, tmp_path):
    with pytest.raises(KeyError):
        run(store, write_har(tmp_path, entry()), actor="nobody")


def test_cookie_only_session_is_not_called_anonymous(store, tmp_path):
    path = write_har(tmp_path, entry(headers=[("Cookie", "sid=abc")]), entry(cookies=[("sid", "abc")]))
    run(store, path)
    assert {e["actor"] for e in events(store)} == {"unknown"}


def test_token_binding_learned_from_login_response(store, tmp_path):
    lab_token = "lab.Zx9-not-a-real-token-1234567890abcdefghij"
    base = "http://127.0.0.1:8000"
    login = entry("POST", base + "/__lab/auth/token", body=json.dumps({"Email": "support-a@lab.test", "Password": "x"}),
                  response={"Token": lab_token, "TokenType": "Bearer", "ActorID": "actor-support-a", "Role": "Support"})
    before = entry("GET", base + "/lab/v1/resources", token=lab_token)
    path = write_har(tmp_path, before, login, entry("GET", base + "/lab/v1/resources", token=lab_token), name="c.har")
    inv = custom()
    result = import_har(path, store, run_id=RUN, inventory=inv)
    actors = [e["actor"] for e in sorted(events(store), key=lambda e: e["metadata"]["import_index"])]
    assert actors == ["unknown", "anonymous", "support-a"]  # unknown until the login response is seen
    assert result["report"]["credential_bindings_learned"] == 1
    assert lab_token not in json.dumps([e for e in events(store)], default=str)


def test_conflicting_binding_is_ignored_not_fatal(store, tmp_path):
    base = "http://127.0.0.1:8000"
    tok = "lab.same-token-for-two-actors-0123456789abcdef"
    a = entry("POST", base + "/__lab/auth/token", response={"Token": tok, "ActorID": "actor-admin-a"})
    b = entry("POST", base + "/__lab/auth/token", response={"Token": tok, "ActorID": "actor-supplier-a"})
    result = import_har(write_har(tmp_path, a, b), store, run_id=RUN, inventory=custom())
    assert result["report"]["credential_bindings_learned"] == 1


# -------------------------------------------------------------------- scope
def test_out_of_scope_hosts_are_skipped_and_reported(store, tmp_path):
    path = write_har(tmp_path, entry(token="tok_alice_1_1"),
                     entry(url="https://www.googletagmanager.com/gtm.js"),
                     entry(url="http://127.0.0.1:9999/tickets"),
                     entry(url="http://127.0.0.1:8001/tickets"))
    result = run(store, path)
    assert len(events(store)) == 2
    assert result["entries"] == 4
    assert result["report"]["skipped_out_of_scope"] == {"127.0.0.1:9999": 1, "www.googletagmanager.com": 1}


def test_scope_fills_default_ports_and_honours_allowed_paths(tmp_path):
    path = tmp_path / "inventory.yaml"
    path.write_text(
        "target_id: t\nhosts:\n  - base_url: https://api.test\n    allowed_paths: ['/v1']\n"
        "actors:\n  - label: a\n    credential_source: har_session\n    identifiers: {username: a}\n",
        encoding="utf-8",
    )
    inv = load_inventory(path)
    assert inv.is_in_scope("https", "api.test", "/v1/items")
    assert inv.is_in_scope("https", "API.test:443", "/v1")  # same host, explicit default port
    assert not inv.is_in_scope("http", "api.test", "/v1/items")  # port 80 is a different endpoint
    assert not inv.is_in_scope("https", "api.test", "/v10/items")  # prefix must end at a segment
    assert not inv.is_in_scope("https", "api.test", "/admin")
    assert not inv.is_in_scope("https", "api.test.evil.test", "/v1")


# --------------------------------------------------------------- operations
def test_operation_matching_prefers_literals_and_flags_ambiguity(store, tmp_path):
    ops = [op("getTicket", "GET", "/tickets/{id}"), op("searchTickets", "GET", "/tickets/search"),
           op("a", "GET", "/x/{p}/y"), op("b", "GET", "/x/y/{q}"), op("health", "GET", "/health/")]
    m = OperationMatcher(ops)
    assert m.match("GET", "/tickets/42") == ("getTicket", False)
    assert m.match("GET", "/tickets/search") == ("searchTickets", False)
    assert m.match("get", "/health") == ("health", False)
    assert m.match("GET", "/x/y/y") == (None, True)
    assert m.match("POST", "/tickets/42") == (None, False)
    assert m.match("GET", "/tickets/42/extra") == (None, False)


def test_undocumented_requests_are_flagged_only_when_a_spec_is_given(store, tmp_path):
    path = write_har(tmp_path, entry(url=BASE + "/secret-admin"), entry(url=BASE + "/tickets"))
    with_spec = run(store, path, operations=[op("list", "GET", "/tickets")])
    flagged = {e["path"]: (e["operation_id"], bool(e["undocumented"])) for e in events(store)}
    assert flagged == {"/secret-admin": (None, True), "/tickets": ("list", False)}
    assert with_spec["report"]["undocumented"] == 1


def test_without_a_spec_operation_stays_null_and_nothing_is_flagged(store, tmp_path):
    result = run(store, write_har(tmp_path, entry()))
    ev = events(store)[0]
    assert ev["operation_id"] is None and not ev["undocumented"]
    assert result["report"]["undocumented"] == 0


# ---------------------------------------------------------------- coverage
def test_coverage_report_lists_operations_parameters_and_actors(store, tmp_path):
    path = write_har(
        tmp_path,
        entry("GET", BASE + "/tickets?status=open&page=2", token="tok_alice_1_1"),
        entry("POST", BASE + "/tickets", token="tok_amy_1_1", body=json.dumps({"title": "t", "priority": "low"})),
        entry("POST", BASE + "/tickets", token="tok_amy_1_2", body=json.dumps({"title": "t2", "assignee_id": 1})),
    )
    report = run(store, path, operations=[op("list", "GET", "/tickets"), op("create", "POST", "/tickets")])["report"]
    assert report["operations"] == {"create": 2, "list": 1}
    assert report["parameters"] == {"create": ["assignee_id", "priority", "title"], "list": ["page", "status"]}
    assert report["actors"] == {"alice": 1, "amy": 2}


# --------------------------------------------------------------- the parser
def test_parser_is_pure_and_returns_raw_unattributed_records(tmp_path):
    path = write_har(tmp_path, entry("POST", BASE + "/t?access_token=zzz", token="tok_alice_1_1", body='{"a":1}'))
    exchanges, fmt, digest = parse_har_file(path)
    ex = exchanges[0]
    assert fmt == "json" and len(digest) == 64
    assert ex.query == "access_token=zzz"  # raw: redaction is the stage's job
    assert ex.request_body == b'{"a":1}' and ex.request_value == {"a": 1}
    assert not hasattr(ex, "actor") and not hasattr(ex, "operation_id")


def test_xml_har_with_lab_labels_is_rejected(store, tmp_path):
    shell = (
        "<log><version>1.2</version><entries><entry>{extra}"
        "<request><method>GET</method><url>http://127.0.0.1:8001/health</url>{headers}</request>"
        "<response><status>200</status></response></entry></entries></log>"
    )
    cases = {
        "field": shell.format(extra="<_actor>alice</_actor>", headers=""),
        "header": shell.format(
            extra="",
            headers="<headers><header><name>X-Lab-Case</name><value>c1</value></header></headers>",
        ),
    }
    for name, xml in cases.items():
        path = tmp_path / f"{name}.xml"
        path.write_text(xml, encoding="utf-8")
        with pytest.raises(LabLabelError, match="lab-only"):
            run(store, path)
    assert events(store) == []
