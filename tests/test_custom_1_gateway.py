"""custom_1 target configs are enforced by the shared OpenAPI policy engine."""
from pathlib import Path

import yaml

from src.allowlist.builder import build_allowlist
from src.common.types import GatewayRequest
from src.gateway.engine import decide

ROOT = Path(__file__).resolve().parents[1]


def target_allowlist(app: str):
    config = yaml.safe_load((ROOT / "config" / app / "gateway.yaml").read_text(encoding="utf-8"))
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


def test_tenantdesk_allows_documented_read_and_requires_stage_for_write():
    config, allowlist = target_allowlist("tenantdesk")
    host = "127.0.0.1:8001"
    assert decide(req("GET", "/tickets/1001", host), allowlist=allowlist, config=config).action == "forwarded"
    assert decide(req("POST", "/auth/login", host), allowlist=allowlist, config=config).reason == "write_requires_approval"
    capture_cfg = {**config, "approval_stage": "lab_capture"}
    assert decide(req("POST", "/auth/login", host), allowlist=allowlist, config=capture_cfg).action == "forwarded"


def test_documented_write_requires_config_approval_and_ignores_header():
    config, allowlist = target_allowlist("tenantdesk")
    host = "127.0.0.1:8001"
    # Even with x-range-approval header, probe stage does not allow terminal DELETE.
    probe_cfg = {**config, "approval_stage": "probe"}
    blocked = decide(
        req("DELETE", "/tickets/1001", host, headers={"x-range-approval": "true"}),
        allowlist=allowlist,
        config=probe_cfg,
    )
    assert blocked.action == "blocked"
    assert blocked.reason == "write_requires_approval"
    capture_cfg = {**config, "approval_stage": "lab_capture"}
    approved = decide(req("DELETE", "/tickets/1001", host), allowlist=allowlist, config=capture_cfg)
    assert approved.action == "forwarded"


def test_reset_is_explicit_extra_method_and_requires_approval():
    config, allowlist = target_allowlist("tenantdesk")
    host = "127.0.0.1:8001"
    capture_cfg = {**config, "approval_stage": "lab_capture"}
    assert decide(req("POST", "/_lab/reset", host), allowlist=allowlist, config=capture_cfg).action == "blocked"
    approved = decide(req("POST", "/_lab/reset", host, actor="lab-control"),
                      allowlist=allowlist, config=capture_cfg)
    assert approved.action == "forwarded"


def test_undocumented_and_out_of_scope_requests_remain_default_denied():
    config, allowlist = target_allowlist("shopflow")
    assert decide(req("GET", "/not-documented", "127.0.0.1:8002"), allowlist=allowlist, config=config).reason == "undocumented_operation"
    assert decide(req("GET", "/orders", "127.0.0.1:8001"), allowlist=allowlist, config=config).reason == "out_of_scope_host"


def test_kill_switch_blocks_documented_read():
    config, allowlist = target_allowlist("shopflow")
    verdict = decide(req("GET", "/tickets", "127.0.0.1:8002"),
                     allowlist=allowlist, config={**config, "kill_switch": True})
    assert verdict.action == "blocked"
    assert verdict.reason == "kill_switch"
