"""Objects that live under another object, checked through whole runs of the ticket app."""

import copy
import importlib.util
import json
from collections import Counter
from pathlib import Path

import pytest

_spec = importlib.util.spec_from_file_location("nested_slice_app", Path(__file__).resolve().parents[1] / "_slice_app.py")
slice_app = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(slice_app)


def _jsonl(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def _json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def _op(operation_id, *params, body=False):
    """A minimal operation with string path parameters and, optionally, a required ``text``."""
    op = {"operationId": operation_id, "responses": {"200": {"description": "ok"}},
          "parameters": [{"name": n, "in": "path", "required": True, "schema": {"type": "string"}} for n in params]}
    if body:
        op["requestBody"] = {"content": {"application/json": {"schema": {
            "type": "object", "required": ["text"], "properties": {"text": {"type": "string"}}}}}}
    return op


def _spec_with(**paths):
    spec = copy.deepcopy(slice_app.SPEC)
    for item in paths.values():
        spec["paths"].update(item)
    return spec


LIST = {"/tickets/{ticket_id}/comments": {"get": _op("list_comments", "ticket_id"), "post": _op("add_comment", "ticket_id", body=True)}}
ITEM = {"/tickets/{ticket_id}/comments/{comment_id}": {"get": _op("get_comment", "ticket_id", "comment_id")}}


def _comments(*, item_flawed=False, list_flawed=False, author=True, show_ticket=False, refuse_create=False):
    """Comments under a ticket. A flawed read skips the owner check of the ticket (list) or the comment (item)."""
    def route(app, original):
        app.comments = {}

        def serve(method, path, user, body):
            parts = path.strip("/").split("/")
            if user is None or len(parts) < 3 or parts[0] != "tickets" or parts[2] != "comments":
                return original(method, path, user, body)
            me, ticket = slice_app.USERS[user]["id"], app.tickets.get(parts[1])
            if ticket is None:
                return 404, {"error": "no ticket"}
            mine = ticket["owner"] == me
            if method == "POST":
                if refuse_create or not mine:
                    return 403, {"error": "no"}
                row = {"id": f"c-{len(app.comments) + 1}", "text": body.get("text"), "ticket_id": parts[1]}
                row.update({"author": me} if author else {})
                app.comments[row["id"]] = row
                return 201, {"id": row["id"]}
            rows = [c for c in app.comments.values() if c["ticket_id"] == parts[1]]
            if len(parts) == 3:
                return (200, rows) if mine or list_flawed else (404, {"error": "not found"})
            row = next((c for c in rows if c["id"] == parts[3]), None)
            if row is None or not (mine or item_flawed):
                return 404, {"error": "not found"}
            return 200, {**row, "ticket": {"id": ticket["id"], "owner": ticket["owner"]}} if show_ticket else row
        return serve
    return route


def _f1(run, operation_id):
    return [f for f in _jsonl(run / "exports" / "findings.jsonl")
            if f["family"] == "F1" and f["target"]["operation_id"] == operation_id and f["finding_class"] == "primary"]


def _planted(run, resource):
    return [o for o in _jsonl(run / "artifacts" / "infer" / "planted.jsonl") if o["resource"] == resource]


def test_children_are_planted_under_their_creators_own_objects(tmp_path):
    run, app = slice_app.run_slice(tmp_path, _comments(), spec=_spec_with(a=LIST))

    tickets = {o["object_id"]: o["creator_actor"] for o in _planted(run, "tickets")}
    comments = _planted(run, "comments")
    assert Counter(o["creator_actor"] for o in comments) == {"actor-alice": 2, "actor-bob": 2, "actor-gina": 2}
    assert all(tickets[o["parent_ids"]["ticket_id"]] == o["creator_actor"] for o in comments)
    assert len({o["parent_ids"]["ticket_id"] for o in comments}) == len(comments)
    assert {o["owner_field"] for o in comments} == {"author"}


def test_a_flawed_child_read_is_a_violation_and_a_checked_one_is_safe(tmp_path):
    spec = _spec_with(a=LIST, b=ITEM)
    flawed, _ = slice_app.run_slice(tmp_path / "flawed", _comments(item_flawed=True), spec=spec)
    checked, _ = slice_app.run_slice(tmp_path / "checked", _comments(), spec=spec)

    assert {f["target"]["resource_type"] for f in _f1(flawed, "get_comment")} == {"comments"}
    assert {f["verdict"] for f in _f1(flawed, "get_comment")} == {"violation"}
    assert {f["verdict"] for f in _f1(checked, "get_comment")} == {"safe"}


def test_a_nested_list_is_judged_against_the_parent(tmp_path):
    run, _ = slice_app.run_slice(tmp_path, _comments(), spec=_spec_with(a=LIST))

    findings = _f1(run, "list_comments")
    assert findings and {(f["target"]["resource_type"], f["verdict"]) for f in findings} == {("tickets", "safe")}
    assert {f["target"]["object_ref"] for f in findings} <= {o["object_id"] for o in _planted(run, "tickets")}


def test_the_parents_owner_is_no_evidence_for_the_child(tmp_path):
    """The comment names no author, only the ticket it belongs to and that ticket's owner."""
    route = _comments(item_flawed=True, author=False, show_ticket=True)
    run, _ = slice_app.run_slice(tmp_path, route, spec=_spec_with(a=LIST, b=ITEM))

    assert {o["owner_field"] for o in _planted(run, "comments")} == {None}
    assert {f["verdict"] for f in _f1(run, "get_comment")} == {"needs_review"}


def test_a_child_without_a_parent_is_reported_with_that_reason(tmp_path):
    def route(app, original):
        nested = _comments()(app, original)
        return lambda method, path, user, body: (
            (400, {"error": "no"}) if (method, path) == ("POST", "/tickets") else nested(method, path, user, body))

    run, app = slice_app.run_slice(tmp_path, route, spec=_spec_with(a=LIST))

    unplanted = {u["resource"]: u["reason"] for u in _json(run / "artifacts" / "plant" / "unplanted.json")["unplanted"]}
    assert unplanted["comments"] == "parent_not_created"
    assert not [path for method, path in app.requests if method == "POST" and path.endswith("/comments")]


def test_every_request_of_a_sequence_has_its_own_step(tmp_path):
    run, _ = slice_app.run_slice(tmp_path, _comments(), spec=_spec_with(a=LIST, b=ITEM))

    steps = Counter((e["sequence_id"], e["step_idx"]) for e in _jsonl(run / "exports" / "events.jsonl") if e["origin"] == "system")
    assert steps and max(steps.values()) == 1


@pytest.mark.parametrize("flawed", [False, True])
def test_a_tenant_in_the_path_is_a_scope_and_not_a_parent(tmp_path, flawed):
    spec = json.loads(json.dumps(slice_app.SPEC).replace('"/tickets', '"/tenants/{tenant_id}/tickets'))
    for path, item in spec["paths"].items():
        if path.startswith("/tenants/"):
            for op in item.values():
                op.setdefault("parameters", []).append({"name": "tenant_id", "in": "path", "required": True, "schema": {"type": "string"}})

    def route(app, original):
        def serve(method, path, user, body):
            parts = path.strip("/").split("/")
            if parts[0] != "tenants":
                return original(method, path, user, body)
            if user is None or parts[1] != slice_app.USERS[user]["tenant"]:
                return 403, {"error": "other tenant"}
            return original(method, "/" + "/".join(parts[2:]), user, body)
        return serve

    run, _ = slice_app.run_slice(tmp_path, route, flawed=flawed, spec=spec)

    planted = _planted(run, "tickets")
    assert len(planted) == 6 and {o["parent"] for o in planted} == {None}
    assert _json(run / "artifacts" / "infer" / "tags.json")["tags"]["list_tickets"]["tag"] == "read"
    assert {f["verdict"] for f in _f1(run, "get_ticket")} == {"violation" if flawed else "safe"}
