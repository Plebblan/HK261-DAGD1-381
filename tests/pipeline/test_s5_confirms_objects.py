"""S4 only creates; S5 tests each targeted GET, confirms the objects and reports what it did not try (Q-105)."""

import copy
import importlib.util
import json
from pathlib import Path

import pytest

from src.cli import main

ROOT = Path(__file__).resolve().parents[2]

_spec = importlib.util.spec_from_file_location("s5_slice_app", ROOT / "tests" / "_slice_app.py")
slice_app = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(slice_app)


def _json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def _jsonl(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def _infer(run, name):
    path = run / "artifacts" / "infer" / name
    return _jsonl(path) if name.endswith(".jsonl") else _json(path)


def _tag(run, operation_id="get_ticket"):
    return _infer(run, "tags.json")["tags"][operation_id]["tag"]


def _spec_with(paths=None, *, drop=()):
    """The ticket app's spec with extra path items and without the ``(path, method)`` pairs in ``drop``."""
    spec = copy.deepcopy(slice_app.SPEC)
    for path, method in drop:
        del spec["paths"][path][method]
    for path, item in (paths or {}).items():
        spec["paths"].setdefault(path, {}).update(item)
    return spec


def _op(operation_id, *path_params, query=()):
    """A minimal operation with string parameters."""
    params = [{"name": n, "in": "path", "required": True, "schema": {"type": "string"}} for n in path_params]
    params += [{"name": n, "in": "query", "required": True, "schema": {"type": "string"}} for n in query]
    return {"operationId": operation_id, "parameters": params, "responses": {"200": {"description": "ok"}}}


def _on_item_read(change):
    """Routing where ``change(app, ticket_id, payload)`` edits each successful single-ticket reply."""
    def route(app, original):
        def serve(method, path, user, body):
            status, payload = original(method, path, user, body)
            if method == "GET" and status == 200 and path.startswith("/tickets/"):
                payload = change(app, path.rsplit("/", 1)[-1], payload)
            return status, payload
        return serve
    return route


# ------------------------------------------------------------------ S4 only creates

def test_planting_sends_no_read_of_what_it_creates(tmp_path):
    run, _ = slice_app.run_slice(tmp_path)

    planting = [e for e in _jsonl(run / "exports" / "events.jsonl") if str(e.get("sequence_id")).startswith("b-plant-")]
    assert "create_ticket" in {e["operation_id"] for e in planting}
    assert not {e["operation_id"] for e in planting} & {"list_tickets", "get_ticket"}
    created = _jsonl(run / "artifacts" / "plant" / "created.jsonl")
    assert len(created) == 6                                  # three actors, two tickets each
    assert not (run / "artifacts" / "plant" / "planted.jsonl").exists()


def test_created_values_are_stored_as_hashes_only(tmp_path):
    def route(app, original):
        def serve(method, path, user, body):
            status, payload = original(method, path, user, body)
            if status == 201:
                payload = {**payload, "pin": "pin-raw-value-77"}
            return status, payload
        return serve

    run, _ = slice_app.run_slice(tmp_path, route)

    text = (run / "artifacts" / "plant" / "created.jsonl").read_text(encoding="utf-8")
    assert "pin-raw-value-77" not in text
    rows = [json.loads(line) for line in text.splitlines()]
    assert rows and all(set(row["created_hashes"]) == {"title"} and "pin" in row["reply_hashes"] for row in rows)


def test_an_owner_shown_only_by_the_create_reply_is_still_evidence(tmp_path):
    def route(app, original):
        def serve(method, path, user, body):
            status, payload = original(method, path, user, body)
            if status == 201:
                payload = {**payload, "owner": slice_app.USERS[user]["id"]}
            elif method == "GET" and path.startswith("/tickets/") and status == 200:
                payload = {k: v for k, v in payload.items() if k != "owner"}
            return status, payload
        return serve

    run, _ = slice_app.run_slice(tmp_path, route)

    rule = _json(run / "artifacts" / "model" / "model_v1.json")["access_policy"]["ownership_rules"]["tickets"]
    assert (rule["value"]["owner_field"], rule["tier"]) == ("owner", "strong")


# ------------------------------------------------------------------ is the GET safe to send?

def test_a_get_that_deletes_another_object_is_terminal(tmp_path):
    """Both replies look the same; only the list shows the damage."""
    def change(app, ticket_id, payload):
        others = [i for i, t in app.tickets.items() if i != ticket_id and t["owner"] == payload["owner"]]
        if others:
            del app.tickets[others[0]]
        return payload

    run, _ = slice_app.run_slice(tmp_path, _on_item_read(change))

    assert _tag(run) == "terminal"
    assert _infer(run, "infer_report.json")["surprise"]["operation_id"] == "get_ticket"


def test_a_get_that_deletes_its_own_object_is_terminal_planted(tmp_path):
    def change(app, ticket_id, payload):
        del app.tickets[ticket_id]
        return payload

    run, _ = slice_app.run_slice(tmp_path, _on_item_read(change))

    assert _tag(run) == "terminal_planted"


def test_a_created_field_that_changes_between_reads_is_an_effect(tmp_path):
    """``title`` was sent at creation, so it is never masked as volatile."""
    run, _ = slice_app.run_slice(tmp_path, _on_item_read(
        lambda app, ticket_id, payload: {**payload, "title": f"{payload['title']} v{payload['read_count']}"}))

    assert _tag(run) == "mutate"
    assert "title" not in _infer(run, "volatile_masks.json")["masks"]["get_ticket"]["masked_paths"]


def test_a_state_field_that_changes_between_reads_is_an_advance(tmp_path):
    run, _ = slice_app.run_slice(tmp_path, _on_item_read(
        lambda app, ticket_id, payload: {**payload, "priority": "high" if payload["read_count"] % 2 else "low"}))

    assert _tag(run) == "advance"


def test_a_difference_in_shape_alone_stays_a_read_but_unstable(tmp_path):
    run, _ = slice_app.run_slice(tmp_path, _on_item_read(
        lambda app, ticket_id, payload: {**payload, "hint": "x"} if payload["read_count"] % 2 else payload))

    assert _tag(run) == "read"
    assert _infer(run, "volatile_masks.json")["masks"]["get_ticket"]["baseline_unstable"] is True


def test_a_view_counter_is_masked_and_the_get_is_a_read(tmp_path):
    run, _ = slice_app.run_slice(tmp_path)

    assert _tag(run) == "read"
    assert _infer(run, "volatile_masks.json")["masks"]["get_ticket"]["masked_paths"] == ["read_count"]


def test_a_field_that_always_changes_in_the_list_is_no_effect(tmp_path):
    """age moves on every request, whoever sends it, so it says nothing about the GET under test."""
    def route(app, original):
        def serve(method, path, user, body):
            status, payload = original(method, path, user, body)
            if method == "GET" and path == "/tickets" and status == 200:
                payload = [{**entry, "age": len(app.requests)} for entry in payload]
            return status, payload
        return serve

    run, _ = slice_app.run_slice(tmp_path, route)

    assert {_tag(run, op) for op in ("get_ticket", "list_tickets", "health")} == {"read"}


def test_missing_or_reformatted_created_values_do_not_fail_the_read(tmp_path):
    """``pin`` is never returned and ``amount`` comes back as a number."""
    spec = _spec_with()
    body = spec["paths"]["/tickets"]["post"]["requestBody"]["content"]["application/json"]["schema"]
    body["required"] += ["pin", "amount"]
    body["properties"].update(pin={"type": "string", "example": "4711"}, amount={"type": "string", "example": "1.00"})

    run, _ = slice_app.run_slice(tmp_path, _on_item_read(lambda app, ticket_id, payload: {**payload, "amount": 1}), spec=spec)

    assert _tag(run) == "read"


def test_a_get_with_more_path_after_the_id_is_tested_too(tmp_path):
    def route(app, original):
        def serve(method, path, user, body):
            if method == "GET" and path.endswith("/history") and user:
                return 200, {"events": []}
            return original(method, path, user, body)
        return serve

    spec = _spec_with({"/tickets/{ticket_id}/history": {"get": _op("ticket_history", "ticket_id")}})
    run, _ = slice_app.run_slice(tmp_path, route, spec=spec)

    assert _tag(run, "ticket_history") == "read"


# ------------------------------------------------------------------ which GET confirms an object?

def test_a_type_without_a_list_is_confirmed_by_its_item_read(tmp_path):
    run, _ = slice_app.run_slice(tmp_path, spec=_spec_with(drop=[("/tickets", "get")]))

    planted = _infer(run, "planted.jsonl")
    assert len(planted) == 6
    assert {(o["owner_field"], o["tenant_field"]) for o in planted} == {("owner", "tenant_id")}


def test_a_get_that_does_not_show_our_object_confirms_nothing(tmp_path):
    """The reply names the caller but carries neither the created id nor the run tag."""
    run, _ = slice_app.run_slice(
        tmp_path, _on_item_read(lambda app, ticket_id, payload: {"ok": True, "owner": payload["owner"]}),
        spec=_spec_with(drop=[("/tickets", "get")]))

    assert _tag(run) == "read"
    assert _infer(run, "planted.jsonl") == []
    assert ["create_ticket", "not_observable"] in _json(run / "artifacts" / "report" / "summary.json")["unplanted"]


def test_an_object_no_read_finds_is_reported_unplanted(tmp_path):
    def route(app, original):
        def serve(method, path, user, body):
            if method == "GET" and path.startswith("/tickets"):
                return (200, []) if path == "/tickets" else (404, {"error": "not found"})
            return original(method, path, user, body)
        return serve

    run, _ = slice_app.run_slice(tmp_path, route)

    assert ["create_ticket", "not_observable"] in _json(run / "artifacts" / "report" / "summary.json")["unplanted"]


# ------------------------------------------------------------------ nothing is held back silently

HELD_BACK = {
    "login": "auth_operation",
    "create_ticket": "writes_not_classified",
    "edit_ticket": "writes_not_classified",
    "seed_status": "risky_name",
    "ticket_report": "object_ref_not_fillable",
    "get_order": "no_own_object",
    "ticket_diff": "needs_other_ids",
    "ticket_secret": "excluded",
}


def _held_back_run(tmp_path):
    """A run on a spec with one operation per ``held_back`` reason."""
    spec = _spec_with({
        "/tickets/{ticket_id}": {"patch": _op("edit_ticket", "ticket_id")},
        "/seed-status": {"get": _op("seed_status")},
        "/report": {"get": _op("ticket_report", query=("ticket_id",))},
        "/orders/{order_id}": {"get": _op("get_order", "order_id")},
        "/tickets/{ticket_id}/{revision_id}/diff": {"get": _op("ticket_diff", "ticket_id", "revision_id")},
        "/tickets/{ticket_id}/secret": {"get": _op("ticket_secret", "ticket_id")},
    })
    return slice_app.run_slice(tmp_path, spec=spec, config="excluded_operations: [ticket_secret]\n")


def test_every_held_back_operation_is_listed_with_its_reason(tmp_path):
    run, app = _held_back_run(tmp_path)

    held = _infer(run, "infer_report.json")["held_back"]
    assert {h["operation_id"]: h["reason"] for h in held} == HELD_BACK
    assert {"operation_id": "seed_status", "method": "GET", "route": "/seed-status", "reason": "risky_name"} in held
    assert not [path for _, path in app.requests if path.startswith(("/seed-status", "/report", "/orders")) or path.endswith(("/diff", "/secret"))]


def test_held_back_operations_reach_the_summary_the_counter_and_the_console(tmp_path, capsys):
    run, _ = _held_back_run(tmp_path)

    summary = _json(run / "artifacts" / "report" / "summary.json")
    assert {h["operation_id"] for h in summary["held_back"]} == set(HELD_BACK)
    assert summary["held_back_by_reason"]["writes_not_classified"] == 2
    assert _json(run / "exports" / "run.json")["counts"]["skipped_by_config"] == len(HELD_BACK)
    assert "held back:" in capsys.readouterr().err


def test_a_get_without_a_usable_answer_is_unverified_not_held_back(tmp_path):
    run, _ = slice_app.run_slice(tmp_path, spec=_spec_with({"/broken": {"get": _op("broken")}}))

    report = _infer(run, "infer_report.json")
    assert {"operation_id": "broken", "status": 404} in report["unverified"]
    assert "broken" not in {h["operation_id"] for h in report["held_back"]}


def test_read_only_mode_sends_no_create_and_says_why(tmp_path):
    """Also covers planting in ``read_only`` mode, which must send no write (Q-86)."""
    run, app = slice_app.run_slice(tmp_path, config="isolation: {mode: read_only}\n")

    assert ("POST", "/tickets") not in app.requests
    held = {h["operation_id"]: h["reason"] for h in _infer(run, "infer_report.json")["held_back"]}
    assert held["create_ticket"] == held["get_ticket"] == "read_only_mode"


def test_every_operation_of_a_real_spec_is_accounted_for(tmp_path):
    """A dry run reaches no actor, so nothing is learned and nothing may go missing."""
    openapi = ROOT / "lab-apps" / "custom" / "docs" / "openapi.json"
    assert main(["run", "--dry-run", "--config", str(ROOT / "config" / "custom" / "config.yaml"), "--openapi", str(openapi),
                 "--inventory", str(ROOT / "inventory" / "custom" / "inventory.yaml"), "--runs-root", str(tmp_path / "runs")]) in (0, 1)
    run = next(p.parent for p in (tmp_path / "runs").rglob("artifacts"))

    report = _infer(run, "infer_report.json")
    groups = [set(_infer(run, "tags.json")["tags"]), {u["operation_id"] for u in report["unverified"]},
              {h["operation_id"] for h in report["held_back"]}]
    expected = {o["operation_id"] for o in _json(run / "artifacts" / "operations.json")["operations"]}
    assert set().union(*groups) == expected
    assert sum(map(len, groups)) == len(expected)             # no operation is counted twice


# ------------------------------------------------------------------ replies that nest the object

def _nested(app, original):
    """The item read answers ``{"ticket": {...}}`` with the owner one level deeper, and there is no list."""
    def serve(method, path, user, body):
        status, payload = original(method, path, user, body)
        if method == "GET" and status == 200 and path.startswith("/tickets/"):
            row = {k: v for k, v in payload.items() if k != "owner"}
            payload = {"ticket": {**row, "product": {"id": 1}, "user": {"id": payload["owner"]}}, "note": "ok"}
        return status, payload
    return serve


def test_an_object_nested_in_the_item_reply_is_confirmed_with_its_owner(tmp_path):
    run, app = slice_app.run_slice(tmp_path, _nested, flawed=True, spec=_spec_with(drop=[("/tickets", "get")]))

    planted = _infer(run, "planted.jsonl")
    assert len(planted) == 6
    assert {o["owner_field"] for o in planted} == {"user.id"}
    assert ("GET", "/tickets") not in app.requests
    f1 = [f for f in _jsonl(run / "exports" / "findings.jsonl") if f["family"] == "F1"]
    assert f1 and {f["verdict"] for f in f1} == {"violation"}


# ------------------------------------------------------------------ what S4 may send

def test_a_create_needs_no_create_name_and_no_dependency_edge(tmp_path):
    spec = json.loads(json.dumps(slice_app.SPEC).replace("create_ticket", "submitTicketForm"))
    spec["paths"]["/tickets"]["post"]["responses"] = {"201": {"description": "created"}}
    spec["paths"]["/tickets/{ticket_id}"]["get"]["parameters"][0]["name"] = "key"
    spec["paths"]["/tickets/{key}"] = spec["paths"].pop("/tickets/{ticket_id}")
    run, _ = slice_app.run_slice(tmp_path, spec=spec)

    edges = _json(run / "artifacts" / "deps.json")["edges"]
    assert not [e for e in edges if e["producer_op"] == "submitTicketForm"]
    assert {o["create_op"] for o in _infer(run, "planted.jsonl")} == {"submitTicketForm"}


def test_a_post_whose_collection_cannot_be_read_is_never_sent(tmp_path):
    run, app = slice_app.run_slice(tmp_path, spec=_spec_with({"/coupons": {"post": _op("create_coupon")}}))

    assert ("POST", "/coupons") not in app.requests
    held = {h["operation_id"]: h["reason"] for h in _infer(run, "infer_report.json")["held_back"]}
    assert held["create_coupon"] == "writes_not_classified"
