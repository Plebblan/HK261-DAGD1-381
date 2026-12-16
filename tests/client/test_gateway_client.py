"""GatewayClient: the one outbound path (DR13, in-depth §5.2) under run control (DR43)."""

import asyncio
import json
import time

import pytest

from src.client import AdmissionError, AuditFailureError, GatewayClient, StepContext
from src.client.gateway_client import AdmissionToken
from src.common.control import Signal
from src.common.types import VerdictRecord
from src.pipeline.run_control import RunControl, RunControlConfig
from src.store.export import contract_event
from src.store import contracts


def allowlist(port):
    return {
        "scope": {"in_scope_hosts": [f"127.0.0.1:{port}"]},
        "undocumented_policy": "block",
        "entries": [
            {"id": "list_items", "operation_id": "list_items", "method": "GET", "path": "/items"},
            {"id": "get_item", "operation_id": "get_item", "method": "GET", "path": "/items/{id}"},
            {"id": "create_item", "operation_id": "create_item", "method": "POST", "path": "/items"},
            {"id": "start", "operation_id": "start", "method": "GET", "path": "/start"},
        ],
    }


def make_client(target, writer, control=None, config=None, **kwargs):
    control = control or RunControl(RunControlConfig(rate_max=100.0, rate_min=0.5))
    client = GatewayClient(base_url=f"http://127.0.0.1:{target.port}", allowlist=allowlist(target.port),
                           config=config or {}, store_writer=writer, control=control, timeout_s=2.0, **kwargs)
    return client, control


def step(idx=2, role="attack"):
    return StepContext(run_id="r-1", actor="user_b", session_id="sess-b", sequence_id="s-1", step_idx=idx,
                       step_role=role, probe_template="F1.non_owner_same_tenant", valid_request=True, model_version="m1")


def events(store):
    return list(store.get_events(run_id="r-1"))


def test_forwarded_step_is_written_ahead_sent_and_committed(target, evidence):
    store, writer = evidence
    client, control = make_client(target, writer)
    target.script = [(200, {}, {"id": 7, "password": "hunter2"})]
    response = asyncio.run(client.request("GET", "/items/7", step=step()))
    assert response.status == 200 and response.gateway_verdict == "forwarded"
    assert target.requests == [("GET", "/items/7", b"")]
    writer.flush()
    [row] = events(store)
    assert (row["operation_id"], row["route_template"], row["action_id"]) == ("get_item", "/items/{id}", "s-1:2")
    assert row["metadata"]["control"] == {"level": "normal", "rate": 100.0, "seq": 0}
    assert row["response_redacted"]["password"] == "[REDACTED]"
    exported = contract_event(row)
    contracts.validate("event", exported)
    assert exported["response_complete"] and exported["status"] == 200


def test_blocked_request_never_reaches_target_and_is_recorded(target, evidence):
    store, writer = evidence
    client, _ = make_client(target, writer)
    response = asyncio.run(client.request("DELETE", "/items/7", step=step()))
    assert response.status is None and response.gateway_reason == "undocumented_operation"
    assert target.requests == []
    writer.flush()
    assert events(store)[0]["gateway_verdict"] == "blocked"


def test_redirect_is_returned_not_followed(target, evidence):
    _, writer = evidence
    client, _ = make_client(target, writer)
    target.script = [(302, {"location": "http://evil.example/steal"}, {})]
    response = asyncio.run(client.request("GET", "/start", step=step()))
    assert response.status == 302 and response.headers["location"] == "http://evil.example/steal"
    assert len(target.requests) == 1


def test_write_ahead_failure_means_no_send(target, evidence):
    class BrokenWriter:
        async def write_event(self, event):
            raise RuntimeError("disk full")

    client, _ = make_client(target, BrokenWriter())
    with pytest.raises(AuditFailureError):
        asyncio.run(client.request("GET", "/items", step=step()))
    assert target.requests == []


def test_stop_published_during_write_ahead_prevents_the_send(target, evidence):
    store, writer = evidence
    control = RunControl(RunControlConfig(rate_max=100.0))

    class StoppingWriter:
        async def write_event(self, event):
            await writer.write_event(event)
            control.push(Signal("operator", "stop", "kill_switch"))

        async def write_control(self, command):
            return await writer.write_control(command)

    client, _ = make_client(target, StoppingWriter(), control)
    response = asyncio.run(client.request("GET", "/items", step=step()))
    assert response.error == "not_sent:kill_switch" and target.requests == []
    writer.flush()
    [row] = events(store)
    assert row["metadata"]["not_sent_reason"] == "kill_switch"
    assert contract_event(row)["response_complete"] is False


def test_stopped_run_returns_unsent_before_decide(target, evidence):
    """§5.2 step 0: the kill switch is run control's, not the gateway's; nothing is attempted."""
    store, writer = evidence
    client, control = make_client(target, writer)
    control.push(Signal("operator", "stop", "kill_switch"))
    response = asyncio.run(client.request("GET", "/items", step=step()))
    assert response.error == "not_sent:kill_switch" and response.event_id is None and target.requests == []
    writer.flush()
    assert events(store) == []


def test_dry_run_is_recorded_by_the_client_and_never_sent(target, evidence):
    """§5.2 step 2b: dry run is the client's; decide() only answers the scope question."""
    store, writer = evidence
    client, _ = make_client(target, writer, config={"dry_run": True})
    response = asyncio.run(client.request("GET", "/items", step=step()))
    assert response.gateway_verdict == "dry_run" and response.status is None and target.requests == []
    writer.flush()
    [row] = events(store)
    assert row["gateway_verdict"] == "dry_run" and row["operation_id"] == "list_items"


def test_429_is_resent_once_and_first_attempt_is_linked(target, evidence):
    store, writer = evidence
    client, control = make_client(target, writer)
    target.script = [(429, {}, {}), (200, {}, {"ok": True})]
    response = asyncio.run(client.request("GET", "/items", step=step()))
    assert response.status == 200 and response.resent_from is not None
    writer.flush()
    first, second = events(store)
    assert first["metadata"]["resent_as"] == second["event_id"] == response.event_id
    assert first["action_id"] == second["action_id"] == "s-1:2"
    assert control.summary()["resent_steps"] == 1 and control.snapshot().rate == 50.0


def test_second_429_is_returned(target, evidence):
    _, writer = evidence
    client, control = make_client(target, writer)
    target.script = [(429, {}, {}), (429, {}, {})]
    response = asyncio.run(client.request("GET", "/items", step=step()))
    assert response.status == 429 and len(target.requests) == 2
    assert control.snapshot().rate == 25.0


def test_retry_after_holds_the_next_send(target, evidence):
    _, writer = evidence
    client, control = make_client(target, writer)
    target.script = [(429, {"retry-after": "1"}, {}), (200, {}, {})]
    started = time.monotonic()
    asyncio.run(client.request("GET", "/items", step=step()))
    assert time.monotonic() - started >= 0.95
    assert control.summary()["holds"] == 1


@pytest.mark.parametrize("status,stopped,rate", [(502, True, 100.0), (503, True, 100.0), (504, False, 50.0), (500, False, 100.0)])
def test_status_signals(target, evidence, status, stopped, rate):
    _, writer = evidence
    client, control = make_client(target, writer)
    target.script = [(status, {}, {})]
    asyncio.run(client.request("GET", "/items", step=step()))
    state = control.snapshot()
    assert state.stopped is stopped and state.rate == rate
    if stopped:
        assert control.abort["reason"] == "target_server_error"


def test_timeout_is_congestion_and_leaves_step_incomplete(evidence):
    import socket
    store, writer = evidence
    silent = socket.socket()
    silent.bind(("127.0.0.1", 0))
    silent.listen(1)
    port = silent.getsockname()[1]
    try:
        control = RunControl(RunControlConfig(rate_max=100.0))
        client = GatewayClient(base_url=f"http://127.0.0.1:{port}", allowlist=allowlist(port), config={},
                               store_writer=writer, control=control, timeout_s=0.3)
        response = asyncio.run(client.request("GET", "/items", step=step()))
    finally:
        silent.close()
    assert response.error == "timeout" and control.snapshot().rate == 50.0
    writer.flush()
    assert contract_event(events(store)[0])["response_complete"] is False


def test_send_needs_an_unused_admission(target, evidence):
    _, writer = evidence
    client, _ = make_client(target, writer)
    from src.proxy.normalizer import normalize_request
    normalized = normalize_request(method="GET", scheme="http", host=f"127.0.0.1:{target.port}", path="/items")
    forged = AdmissionToken("forged", "e-x", "r-1", VerdictRecord("forwarded"), "now", "127.0.0.1", target.port)
    with pytest.raises(AdmissionError):
        client._send_with_admission(normalized, forged)
    assert target.requests == []


def test_identity_comes_from_step_context_not_headers(target, evidence):
    store, writer = evidence
    client, _ = make_client(target, writer)
    asyncio.run(client.request("GET", "/items", step=step(), headers={"x-lab-actor": "admin", "x-actor": "admin"}))
    writer.flush()
    assert events(store)[0]["actor"] == "user_b"
