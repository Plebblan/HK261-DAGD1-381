"""custom_1 target configs are enforced by the shared OpenAPI policy engine."""
from pathlib import Path

import yaml

from src.allowlist.builder import build_allowlist
from src.common.types import GatewayRequest
from src.gateway.engine import decide

ROOT = Path(__file__).resolve().parents[1]


def target_allowlist(app: str):
    config = yaml.safe_load((ROOT / "config" / app / "config.yaml").read_text(encoding="utf-8"))
    spec = {
        "operations": [
            {"operation_id": "login", "method": "POST", "route_template": "/auth/login"},
            {"operation_id": "list_tickets", "method": "GET", "route_template": "/tickets"},
            {"operation_id": "get_ticket", "method": "GET", "route_template": "/tickets/{ticket_id}"},
            {"operation_id": "delete_ticket", "method": "DELETE", "route_template": "/tickets/{ticket_id}"},
        ]
    }
    return config, build_allowlist(spec, config)


def req(method, path, host, *, actor="actor-test", headers=None):
    return GatewayRequest(method=method, path=path, host=host, actor=actor, headers=headers or {})


def test_tenantdesk_forwards_documented_operations_whatever_their_tag():
    """DR44: destructiveness is the planner's decision; the gateway checks scope and the allowlist."""
    config, allowlist = target_allowlist("tenantdesk")
    host = "127.0.0.1:8001"
    assert decide(req("GET", "/tickets/1001", host), allowlist=allowlist).action == "forwarded"
    assert decide(req("POST", "/auth/login", host), allowlist=allowlist).action == "forwarded"
    spoofed = decide(req("DELETE", "/tickets/1001", host, headers={"x-range-approval": "true"}), allowlist=allowlist)
    assert spoofed.action == "forwarded"
    assert spoofed.metadata == {"operation_id": "delete_ticket", "route_template": "/tickets/{ticket_id}"}


def test_lab_reset_is_excluded_from_scope():
    """Owner 2026-12-16: the lab runner resets the target directly; the gateway never forwards it."""
    config, allowlist = target_allowlist("tenantdesk")
    host = "127.0.0.1:8001"
    verdict = decide(req("POST", "/_lab/reset", host), allowlist=allowlist)
    assert verdict.action == "blocked" and verdict.reason == "excluded_operation"
    flagged = {**allowlist, "undocumented_policy": "allow_and_flag"}   # an exclusion beats allow_and_flag
    assert decide(req("POST", "/_lab/reset", host), allowlist=flagged).reason == "excluded_operation"
    assert decide(req("PUT", "/_lab/reset", host), allowlist=allowlist).reason == "undocumented_operation"


def test_undocumented_and_out_of_scope_requests_remain_default_denied():
    config, allowlist = target_allowlist("shopflow")
    assert decide(req("GET", "/not-documented", "127.0.0.1:8002"), allowlist=allowlist).reason == "undocumented_operation"
    assert decide(req("GET", "/orders", "127.0.0.1:8001"), allowlist=allowlist).reason == "out_of_scope_host"


def test_kill_switch_is_not_a_gateway_input():
    """In-depth §4: the kill switch is run control's; decide() has no config argument."""
    _, allowlist = target_allowlist("shopflow")
    assert decide(req("GET", "/tickets", "127.0.0.1:8002"), allowlist=allowlist).action == "forwarded"
