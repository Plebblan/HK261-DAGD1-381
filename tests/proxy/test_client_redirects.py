from __future__ import annotations

import json

import pytest

from src.proxy.client import GatewayDenied, SafetyGateway


def make_client(monkeypatch, responses):
    client = SafetyGateway(
        base_url="http://target.test",
        proxy_url="http://127.0.0.1:8101",
        run_id="redirect-test",
    )
    calls = []

    def fake_request(method, path, **kwargs):
        calls.append((method, path, kwargs))
        status, headers, payload = responses.pop(0)
        return status, json.dumps(payload).encode(), headers, 1.0

    monkeypatch.setattr(client, "_request", fake_request)
    return client, calls


def test_safe_redirect_is_reissued_as_a_new_gateway_request(monkeypatch):
    client, calls = make_client(monkeypatch, [
        (302, {"location": "/health", "x-request-id": "hop-1"}, {"redirect": True}),
        (200, {"x-gateway-verdict": "forwarded", "x-request-id": "hop-2"}, {"ok": True}),
    ])

    result = client.send(
        actor="actor-test", method="GET", path="/start", token="secret",
        approval=True, follow_redirects=True,
    )

    assert result.status_code == 200
    assert result.response == {"ok": True}
    assert [(method, path) for method, path, _ in calls] == [
        ("GET", "/start"), ("GET", "/health")
    ]
    assert calls[0][2]["approval"] is True
    assert calls[1][2]["approval"] is False
    assert all(call[2]["run_id"] == "redirect-test" for call in calls)


@pytest.mark.parametrize("location", [
    "https://attacker.test/steal",
    "//attacker.test/steal",
    "http://user:pass@target.test/secret",
    "https://target.test/downgrade",
    "javascript:alert(1)",
])
def test_rejects_unsafe_redirect_locations(monkeypatch, location):
    client, calls = make_client(monkeypatch, [
        (302, {"location": location}, {"redirect": True}),
    ])
    with pytest.raises(GatewayDenied):
        client.send(actor="actor-test", method="GET", path="/start", follow_redirects=True)
    assert len(calls) == 1


def test_redirect_loop_is_rejected(monkeypatch):
    client, calls = make_client(monkeypatch, [
        (302, {"location": "/again"}, {}),
        (302, {"location": "/start"}, {}),
        (302, {"location": "/again"}, {}),
    ])
    with pytest.raises(GatewayDenied, match="loop"):
        client.send(actor="actor-test", method="GET", path="/start", follow_redirects=True)
    assert len(calls) == 2


def test_post_303_becomes_get_and_drops_body_headers(monkeypatch):
    client, calls = make_client(monkeypatch, [
        (303, {"location": "/result"}, {}),
        (200, {"x-gateway-verdict": "forwarded"}, {"ok": True}),
    ])
    result = client.send(
        actor="actor-test", method="POST", path="/submit",
        json_body={"value": 1}, headers={"Content-Type": "application/json"},
        follow_redirects=True,
    )
    assert result.status_code == 200
    assert calls[1][0] == "GET"
    assert calls[1][1] == "/result"
    assert calls[1][2]["json_body"] is None
    assert "Content-Type" not in calls[1][2]["headers"]


def test_redirects_are_not_followed_by_default(monkeypatch):
    client, calls = make_client(monkeypatch, [
        (302, {"location": "/health"}, {"redirect": True}),
    ])
    result = client.send(actor="actor-test", method="GET", path="/start")
    assert result.status_code == 302
    assert len(calls) == 1
