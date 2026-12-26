"""Logging in: an actor's own login operation, and a 401 in an app that has no identity read."""

import asyncio
import copy
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

import src.probes.stage as probe_stage
from src.client.gateway_client import ClientResponse
from src.session.manager import SendResult, SessionManager

LOGIN = ("POST", "/auth/login")
PARTNER_LOGIN = ("POST", "/auth/partner-login")
# Declared, because without an identity read the inferred ownership is too weak for a violation.
DECLARED_OWNER = (
    "resources:\n  - name: ticket\n    id_params: [ticket_id]\n    operations: [create_ticket, list_tickets, get_ticket]\n"
    "business_rules:\n  object_bindings:\n    - {resource: ticket, bound_to: user, owner_field: owner}\n"
)


@pytest.fixture
def slice_app():
    spec = importlib.util.spec_from_file_location("login_slice_app", Path(__file__).resolve().parents[1] / "_slice_app.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def _lines(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def _primaries(run, actor=None):
    findings = [f for f in _lines(run / "exports" / "findings.jsonl") if f["finding_class"] == "primary"]
    return [f for f in findings if actor is None or f["target"]["test_actor"] == actor]


def _no_identity_spec(slice_app):
    spec = copy.deepcopy(slice_app.SPEC)
    spec["paths"].pop("/users/me")
    return spec


def _foreign(slice_app, app, user, path):
    """True when ``user`` reads a ticket of somebody else."""
    ticket = app.tickets.get(path.rsplit("/", 1)[-1]) if path.startswith("/tickets/") else None
    return bool(user and ticket and ticket["owner"] != slice_app.USERS[user]["id"])


# ------------------------------------------------------------------ own login operation
def test_each_actor_logs_in_only_at_its_own_operation(tmp_path, slice_app):
    spec = copy.deepcopy(slice_app.SPEC)
    spec["paths"]["/auth/partner-login"] = copy.deepcopy(spec["paths"]["/auth/login"])
    spec["paths"]["/auth/partner-login"]["post"]["operationId"] = "partner_login"
    tried = []
    write_inputs = slice_app.write_inputs

    def with_partner(folder, port):
        inputs = write_inputs(folder, port)
        text = inputs["inventory"].read_text(encoding="utf-8")
        inputs["inventory"].write_text(text.replace("  - label: actor-gina\n", "  - label: actor-gina\n    login_operation: partner_login\n"),
                                       encoding="utf-8")
        return inputs

    def route(app, original):
        def serve(method, path, user, body):
            if (method, path) in (LOGIN, PARTNER_LOGIN):
                tried.append((path, body.get("username")))
                if (path == PARTNER_LOGIN[1]) != (body.get("username") == "gina"):
                    return 401, {"error": "not your login"}
                return original(*LOGIN, user, body)
            return original(method, path, user, body)
        return serve

    slice_app.write_inputs = with_partner
    run, _ = slice_app.run_slice(tmp_path, route, spec=spec)

    assert sorted(tried) == [("/auth/login", "alice"), ("/auth/login", "bob"), ("/auth/partner-login", "gina")]
    assert _json(run / "artifacts" / "plant" / "plant_report.json")["ready_check"]["unavailable"] == []


# ------------------------------------------------------------------ no identity read
@pytest.mark.parametrize(("step", "unjudged"), [("attack", 1), ("baseline", 0)])
def test_without_an_identity_read_the_second_attempt_is_judged(tmp_path, slice_app, monkeypatch, step, unjudged):
    """Bob's session expires in S7, on his read of somebody else's ticket or of his own."""
    state = {"probing": False, "expired": False}
    original_stage = probe_stage.stage_probe

    def stage(ctx):
        state["probing"] = True
        return original_stage(ctx)

    def route(app, original):
        def serve(method, path, user, body):
            hit = path.startswith("/tickets/") and _foreign(slice_app, app, user, path) == (step == "attack")
            if user == "bob" and hit and state["probing"] and not state["expired"]:
                state["expired"] = True
                app.tokens.update({token: None for token, name in app.tokens.items() if name == "bob"})
                return 401, {"error": "expired"}
            return original(method, path, user, body)
        return serve

    monkeypatch.setattr(probe_stage, "stage_probe", stage)
    run, app = slice_app.run_slice(tmp_path, route, flawed=True, rules=DECLARED_OWNER, spec=_no_identity_spec(slice_app))

    assert state["expired"]
    assert sorted((f["target"]["test_actor"], f["verdict"]) for f in _primaries(run)) == [
        ("actor-alice", "violation"), ("actor-bob", "violation")]
    assert _json(run / "exports" / "run.json")["counts"]["no_verdict"]["actor_unavailable"] == unjudged
    assert app.requests.count(LOGIN) == len(slice_app.USERS) + 1


def test_a_second_401_after_a_new_login_is_a_safe_deny(tmp_path, slice_app):
    def route(app, original):
        def serve(method, path, user, body):
            return (401, {"error": "not yours"}) if _foreign(slice_app, app, user, path) else original(method, path, user, body)
        return serve

    run, _ = slice_app.run_slice(tmp_path, route, spec=_no_identity_spec(slice_app))

    findings = _primaries(run)
    assert findings and {f["verdict"] for f in findings} == {"safe"}
    assert _json(run / "exports" / "run.json")["counts"]["no_verdict"]["actor_unavailable"] == len(findings)


def test_a_refused_login_gives_no_verdict_and_no_second_attempt(tmp_path, slice_app):
    def route(app, original):
        state = {"locked": False}

        def serve(method, path, user, body):
            if user == "bob" and _foreign(slice_app, app, user, path):
                state["locked"] = True
            if state["locked"] and (user == "bob" or ((method, path) == LOGIN and body.get("username") == "bob")):
                return 401, {"error": "locked"}
            return original(method, path, user, body)
        return serve

    run, _ = slice_app.run_slice(tmp_path, route, flawed=True, rules=DECLARED_OWNER, spec=_no_identity_spec(slice_app))

    assert _primaries(run, "actor-bob") == []
    assert [f["verdict"] for f in _primaries(run, "actor-alice")] == ["violation"]
    assert _json(run / "exports" / "run.json")["counts"]["no_verdict"]["actor_unavailable"] == 1


def test_a_fixed_token_without_an_identity_read_gives_no_verdict_and_stays_usable():
    session = SimpleNamespace(session_id="s1", kind="token")
    inventory = SimpleNamespace(actors={"a": SimpleNamespace(sessions=[session])}, auth=None, get_session=lambda actor, session_id: session)
    manager = SessionManager(inventory=inventory, spec=None, client=object(), run_id="r", tagbook=SimpleNamespace(operations={}))
    manager._credentials[("a", "s1")] = manager._credential("a", "s1", "fixed")
    sent = []

    async def raw_send(**kwargs):
        sent.append(kwargs["operation_id"])
        return SendResult(True, "read_operation", "read", ClientResponse(status=401, event_id="e-1"))

    manager._raw_send = raw_send
    result = asyncio.run(manager.send(stage="probe", operation_id="get_x", actor="a", session_id="s1"))

    assert (result.actor_unavailable, result.event_id, sent) == (True, "e-1", ["get_x"])
    assert manager.is_available("a", "s1")
