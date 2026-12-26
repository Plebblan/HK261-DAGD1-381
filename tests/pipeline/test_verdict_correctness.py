"""Verdicts that must not depend on an expired session, on public data, or on ids shared by two types."""

import copy
import importlib.util
import json
from pathlib import Path

import pytest

DECLARED_OWNER = (
    "resources:\n  - name: ticket\n    id_params: [ticket_id]\n    operations: [create_ticket, list_tickets, get_ticket]\n"
    "business_rules:\n  object_bindings:\n    - {resource: ticket, bound_to: user, owner_field: owner}\n"
)


@pytest.fixture(scope="module")
def slice_app():
    spec = importlib.util.spec_from_file_location("verdict_slice_app", Path(__file__).resolve().parents[1] / "_slice_app.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _findings(run):
    return [json.loads(line) for line in (run / "exports" / "findings.jsonl").read_text(encoding="utf-8").splitlines()]


def _json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def _expire_on_foreign_read(slice_app, *, login_again):
    """Routing under which bob's tokens die when bob first reads a ticket of somebody else."""
    def route(app, original):
        state = {"expired": False}

        def serve(method, path, user, body):
            if path == "/auth/login" and body.get("username") == "bob" and state["expired"] and not login_again:
                return 401, {"error": "locked"}
            ticket = app.tickets.get(path.rsplit("/", 1)[-1])
            if user == "bob" and ticket and ticket["owner"] != slice_app.USERS["bob"]["id"] and not state["expired"]:
                state["expired"] = True
                for token in [t for t, name in app.tokens.items() if name == "bob"]:
                    app.tokens[token] = None
                return 401, {"error": "expired"}
            return original(method, path, user, body)
        return serve
    return route


@pytest.mark.parametrize("login_again", [True, False])
def test_an_expired_session_gives_the_step_no_verdict(tmp_path, slice_app, login_again):
    run, _ = slice_app.run_slice(tmp_path, _expire_on_foreign_read(slice_app, login_again=login_again),
                                 flawed=True, rules=DECLARED_OWNER)

    findings = _findings(run)
    assert not [f for f in findings if f["target"]["test_actor"] == "actor-bob"]
    assert [f["verdict"] for f in findings if f["target"]["test_actor"] == "actor-alice"] == ["violation"]
    assert _json(run / "artifacts" / "oracle" / "oracle_report.json")["unjudged"]["actor_unavailable"] == 1
    assert _json(run / "exports" / "run.json")["counts"]["no_verdict"]["actor_unavailable"] == 1
    sequences = [json.loads(line) for line in (run / "artifacts" / "probe" / "sequences.jsonl").read_text(encoding="utf-8").splitlines()]
    assert [len(s["actor_unavailable_events"]) for s in sequences if s["outcome"] == "actor_unavailable" and s.get("step_event_ids")] == [1]


def test_a_401_to_a_live_session_is_still_a_safe_deny(tmp_path, slice_app):
    def route(app, original):
        def serve(method, path, user, body):
            ticket = app.tickets.get(path.rsplit("/", 1)[-1])
            if user and ticket and ticket["owner"] != slice_app.USERS[user]["id"]:
                return 401, {"error": "not yours"}
            return original(method, path, user, body)
        return serve

    findings = _findings(slice_app.run_slice(tmp_path, route, rules=DECLARED_OWNER)[0])

    assert {f["verdict"] for f in findings} == {"safe"}
    assert "wrong_401" in {f["secondary_class"] for f in findings}


def _public_tickets(app, original):
    """Routing under which every member lists and reads every ticket, with the same fields in both."""
    def serve(method, path, user, body):
        if user is None or method != "GET" or not path.startswith("/tickets"):
            return original(method, path, user, body)
        shown = {i: {k: v for k, v in t.items() if k != "read_count"} for i, t in app.tickets.items()}
        if path == "/tickets":
            return 200, list(shown.values())
        ticket = shown.get(path.rsplit("/", 1)[-1])
        return (200, ticket) if ticket else (404, {"error": "not found"})
    return serve


@pytest.mark.parametrize(("rules", "expected"), [
    ("", ("needs_review", "implicit_allowance")),
    (DECLARED_OWNER, ("violation", None)),
])
def test_data_every_member_may_list_needs_a_declared_rule_to_be_a_violation(tmp_path, slice_app, rules, expected):
    run, _ = slice_app.run_slice(tmp_path, _public_tickets, rules=rules)

    findings = _findings(run)
    assert findings and {(f["verdict"], f["review_reason"]) for f in findings} == {expected}


def test_ids_shared_by_two_types_keep_their_own_type_and_origin(tmp_path, slice_app):
    spec = copy.deepcopy(slice_app.SPEC)
    paths = spec["paths"]
    paths["/zones"] = json.loads(json.dumps(paths["/tickets"]).replace("_ticket", "_zone"))
    paths["/zones/{zone_id}"] = json.loads(
        json.dumps(paths["/tickets/{ticket_id}"]).replace("ticket_id", "zone_id").replace("get_ticket", "get_zone"))
    first_id = {"tickets": 1, "zones": 3}   # overlapping integer ids with different owners

    def route(app, original):
        tables = {"tickets": {}, "zones": {}}

        def serve(method, path, user, body):
            name, _, object_id = path.strip("/").partition("/")
            if user is None or name not in tables:
                return original(method, path, user, body)
            me, table = slice_app.USERS[user], tables[name]
            if method == "POST":
                new_id = first_id[name] + len(table)
                table[str(new_id)] = {"id": new_id, "title": body.get("title"), "owner": me["id"], "tenant_id": me["tenant"]}
                return 201, {"id": new_id}
            if not object_id:
                return 200, [row for row in table.values() if row["owner"] == me["id"]]
            row = table.get(object_id)
            return (200, row) if row and (name == "tickets" or row["owner"] == me["id"]) else (404, {"error": "not found"})
        return serve

    run, _ = slice_app.run_slice(tmp_path, route, spec=spec)

    primaries = [f for f in _findings(run) if f["finding_class"] == "primary"]
    assert {(f["target"]["operation_id"], f["target"]["resource_type"], f["verdict"]) for f in primaries} == {
        ("get_ticket", "tickets", "violation"), ("get_zone", "zones", "safe")}
    planted = [json.loads(line) for line in (run / "artifacts" / "infer" / "planted.jsonl").read_text(encoding="utf-8").splitlines()]
    origin = {(o["resource"], o["object_id"]): o["producing_event_id"] for o in planted}
    assert all(f["evidence_family"]["object_id_origin"] == origin[f["target"]["resource_type"], f["target"]["object_ref"]] for f in primaries)


@pytest.mark.parametrize("throttled", ["owner", "other"])
def test_a_throttled_first_attempt_is_not_judged(tmp_path, slice_app, monkeypatch, throttled):
    """The first probe read of a ticket, by its owner or by another user, gets a 429 and is sent again."""
    from src.probes import stage as probe_stage

    probing, refused = [], []
    real = probe_stage._run

    async def announced(*args, **kwargs):
        probing.append(True)
        return await real(*args, **kwargs)
    monkeypatch.setattr(probe_stage, "_run", announced)

    def route(app, original):
        def serve(method, path, user, body):
            ticket = app.tickets.get(path.rsplit("/", 1)[-1]) if path.startswith("/tickets/") else None
            if probing and not refused and ticket is not None and user is not None:
                reader = "owner" if ticket["owner"] == slice_app.USERS[user]["id"] else "other"
                if reader == throttled:
                    refused.append(path)
                    return 429, {"error": "slow down"}
            return original(method, path, user, body)
        return serve

    run, _ = slice_app.run_slice(tmp_path, route, flawed=True, rules=DECLARED_OWNER)

    events = [json.loads(line) for line in (run / "exports" / "events.jsonl").read_text(encoding="utf-8").splitlines()]
    resent = {e["event_id"]: e["sequence_id"] for e in events if e["metadata"].get("resent_as")}
    assert refused and len(resent) == 1
    primaries = [f for f in _findings(run) if f["finding_class"] == "primary" and f["family"] == "F1"]
    assert primaries and {f["verdict"] for f in primaries} == {"violation"}
    assert [f["sequence_id"] for f in primaries].count(*resent.values()) == 1
    assert not resent.keys() & {f["event_id"] for f in primaries}
