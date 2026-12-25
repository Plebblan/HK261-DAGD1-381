"""What planting and inference observe decides the F1 verdict, checked through whole runs."""

import importlib.util
import json
from pathlib import Path

import pytest

from src.cli import main


DECLARED_OWNER = (
    "resources:\n  - name: ticket\n    id_params: [ticket_id]\n    operations: [create_ticket, list_tickets, get_ticket]\n"
    "business_rules:\n  object_bindings:\n    - {resource: ticket, bound_to: user, owner_field: owner}\n"
)


def _slice_app():
    spec = importlib.util.spec_from_file_location("ownership_slice_app", Path(__file__).resolve().parents[1] / "_slice_app.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _run(tmp_path, route=None, *, flawed=False, rules=""):
    """Run the pipeline on the ticket app.

    ``route(fixture, app, original)`` may replace its routing; ``rules`` is added to the inventory.
    """
    fixture = _slice_app()
    app = fixture.TicketApp(flawed=flawed)
    try:
        if route is not None:
            app._route = route(fixture, app, app._route)
        inputs = fixture.write_inputs(tmp_path, app.port)
        with inputs["inventory"].open("a", encoding="utf-8") as stream:
            stream.write(rules)
        assert main(["run", "--config", str(inputs["config"]), "--openapi", str(inputs["openapi"]),
                     "--inventory", str(inputs["inventory"]), "--runs-root", str(tmp_path / "runs"), "--seed-id", "s"]) == 0
    finally:
        app.close()
    return next(p for p in (tmp_path / "runs" / "slice").iterdir() if p.is_dir())


def _jsonl(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def _f1(run):
    return [f for f in _jsonl(run / "exports" / "findings.jsonl") if f["family"] == "F1"]


def test_objects_shared_inside_a_tenant_are_not_an_f1_violation(tmp_path):
    """Members read each other's tickets by design; bob may not create any."""
    def route(fixture, app, original):
        def serve(method, path, user, body):
            if user is None or not path.startswith("/tickets"):
                return original(method, path, user, body)
            if method == "POST":
                return (403, {"error": "no"}) if user == "bob" else original(method, path, user, body)
            seen = {i: {k: v for k, v in t.items() if k != "owner"} for i, t in app.tickets.items()
                    if t["tenant_id"] == fixture.USERS[user]["tenant"]}
            if path == "/tickets":
                return 200, [{k: t[k] for k in ("id", "title", "tenant_id")} for t in seen.values()]
            ticket = seen.get(path.rsplit("/", 1)[-1])
            return (200, ticket) if ticket else (404, {"error": "not found"})
        return serve

    findings = _f1(_run(tmp_path, route))

    assert findings
    assert {f["verdict"] for f in findings} == {"needs_review"}


def test_lists_are_searched_by_the_types_own_id_key(tmp_path):
    def route(fixture, app, original):
        def rename(entry):
            return {("ticket_id" if k == "id" else k): v for k, v in entry.items()}

        def serve(method, path, user, body):
            status, payload = original(method, path, user, body)
            if path.startswith("/tickets") and status < 300:
                payload = [rename(e) for e in payload] if isinstance(payload, list) else rename(payload)
            return status, payload
        return serve

    run = _run(tmp_path, route)

    views = _jsonl(run / "artifacts" / "infer" / "projections.jsonl")
    own = [v for v in views if v["viewer_actor"] == v["creator_actor"]]
    assert own and all(v["found"] and v["own_planted_visible"] for v in own)
    assert not any(v["found"] for v in views if v["viewer_actor"] != v["creator_actor"])


def test_changing_nested_owner_makes_the_read_unstable_instead_of_masked(tmp_path):
    def route(fixture, app, original):
        def serve(method, path, user, body):
            status, payload = original(method, path, user, body)
            if method == "GET" and status == 200 and path == "/tickets":
                payload = [{**e, "owner": fixture.USERS[user]["id"]} for e in payload]
            elif method == "GET" and status == 200 and path.startswith("/tickets/"):
                payload = {"data": {**payload, "owner": f"u-{payload['read_count']}"}}
            return status, payload
        return serve

    run = _run(tmp_path, route)

    mask = json.loads((run / "artifacts" / "infer" / "volatile_masks.json").read_text(encoding="utf-8"))["masks"]["get_ticket"]
    assert mask["baseline_unstable"] is True
    assert mask["unstable_paths"] == ["data.owner"]
    assert "data.read_count" in mask["masked_paths"]


def test_f1_attack_counts_as_valid_and_names_the_object_origin(tmp_path):
    run = _run(tmp_path, flawed=True, rules=DECLARED_OWNER)

    findings = _f1(run)
    assert findings and {f["verdict"] for f in findings} == {"violation"}
    planted = {o["producing_event_id"] for o in _jsonl(run / "artifacts" / "plant" / "planted.jsonl")}
    assert all(f["evidence_family"]["object_id_origin"] in planted for f in findings)
    record = json.loads((run / "exports" / "run.json").read_text(encoding="utf-8"))
    assert _values(record, "invalid_request") == [0]


@pytest.mark.xfail(strict=True, reason="known gap: an owner shown only by the item read is never observed")
def test_owner_shown_only_by_the_item_read_is_observed(tmp_path):
    """The list shows id and title; only the item read shows ``owner``."""
    findings = _f1(_run(tmp_path, flawed=True))

    assert findings and {f["verdict"] for f in findings} == {"violation"}


def _values(node, key):
    """Every value stored under ``key`` anywhere in a JSON document."""
    if isinstance(node, dict):
        return [v for k, v in node.items() if k == key] + [v for child in node.values() for v in _values(child, key)]
    if isinstance(node, list):
        return [v for child in node for v in _values(child, key)]
    return []
