"""Sessions that expire while no stage is sending are renewed by the next stage's ready check."""

import asyncio
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

import src.probes.stage as probe_stage
from src.session.manager import SessionManager

LOGIN = ("POST", "/auth/login")


@pytest.fixture(scope="module")
def slice_app():
    spec = importlib.util.spec_from_file_location("session_slice_app", Path(__file__).resolve().parents[1] / "_slice_app.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _run(tmp_path, slice_app, monkeypatch, *, expire, login_again=True):
    """Run the slice, optionally ending every session just before S7; returns (run folder, requests before S7, requests from S7 on)."""
    state = {}
    original_stage = probe_stage.stage_probe

    def route(app, original):
        state["app"] = app

        def serve(method, path, user, body):
            if (method, path) == LOGIN and "from" in state and not login_again:
                return 401, {"error": "locked"}
            return original(method, path, user, body)
        return serve

    def stage(ctx):
        if expire:
            state["app"].tokens.update({token: None for token in state["app"].tokens})
        state["from"] = len(state["app"].requests)
        return original_stage(ctx)

    monkeypatch.setattr(probe_stage, "stage_probe", stage)
    run, app = slice_app.run_slice(tmp_path, route, flawed=True)
    return run, app.requests[:state["from"]], app.requests[state["from"]:]


def _json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def test_a_session_that_expired_between_stages_is_logged_in_again_once(tmp_path, slice_app, monkeypatch):
    run, _, later = _run(tmp_path, slice_app, monkeypatch, expire=True)

    assert later.count(LOGIN) == len(slice_app.USERS)
    ready = _json(run / "artifacts" / "probe" / "probe_report.json")["ready_check"]
    assert (len(ready["live"]), ready["unavailable"], ready["reasons"]) == (len(slice_app.USERS), [], {})
    assert _json(run / "artifacts" / "oracle" / "oracle_report.json")["judged"] > 0


def test_a_refused_second_login_leaves_the_actor_unavailable(tmp_path, slice_app, monkeypatch):
    run, _, later = _run(tmp_path, slice_app, monkeypatch, expire=True, login_again=False)

    assert later.count(LOGIN) == len(slice_app.USERS)
    ready = _json(run / "artifacts" / "probe" / "probe_report.json")["ready_check"]
    assert ready["live"] == [] and {r["code"] for r in ready["reasons"].values()} == {"login_refused"}
    assert _json(run / "artifacts" / "oracle" / "oracle_report.json")["judged"] == 0


def test_a_live_session_is_not_logged_in_again(tmp_path, slice_app, monkeypatch):
    _, before, later = _run(tmp_path, slice_app, monkeypatch, expire=False)

    assert (before.count(LOGIN), later.count(LOGIN)) == (len(slice_app.USERS), 0)


@pytest.mark.parametrize(("code", "kind", "logins"), [
    ("identity_read_failed", "password", 1),
    ("identity_mismatch", "password", 1),
    ("identity_read_failed", "token", 0),      # a token given in the inventory has no login to repeat
    ("timeout", "password", 0),                # the target's trouble, not the session's
])
def test_only_a_rejected_session_that_can_log_in_is_renewed(code, kind, logins):
    session = SimpleNamespace(session_id="s1", kind=kind)
    inventory = SimpleNamespace(actors={"a": SimpleNamespace(sessions=[session])}, auth=None, get_session=lambda actor, session_id: session)
    manager = SessionManager(inventory=inventory, spec=None, client=object(), run_id="r", tagbook=None)
    key, calls = ("a", "s1"), {"login": 0, "check": 0}
    manager._credentials[key] = manager._credential("a", "s1", "same")   # the new login returns this value again

    async def liveness(actor, session_id, *, stage):
        calls["check"] += 1
        live = calls["login"] > 0
        if not live:
            manager._fail(actor, session_id, code)
        return live

    async def acquire(actor, session_id):
        calls["login"] += 1
        manager._credentials[key] = manager._credential(actor, session_id, "same")
        return manager._credentials[key]

    manager.liveness, manager.acquire = liveness, acquire
    ready = asyncio.run(manager.ready_check(stage="probe"))

    assert calls == {"login": logins, "check": 1 + logins}
    assert ready["live"] == (["a/s1"] if logins else [])
