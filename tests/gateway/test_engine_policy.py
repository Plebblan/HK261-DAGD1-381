from pathlib import Path
import json
import os

import pytest
import yaml

from src.allowlist.builder import build_allowlist
from src.common.config import load_config, validate_config
from src.common.types import GatewayRequest
from src.gateway.budgets import DEFAULT_BUDGETS, RuntimeBudget
from src.gateway.engine import decide, match_path_template
from src.gateway.kill_switch import KillSwitch


def sample_allowlist():
    return {
        "scope": {"in_scope_hosts": ["127.0.0.1:8001"], "pass_hosts": []},
        "undocumented_policy": "block",
        "approval_stage": "classify",
        "approval_scopes": {
            "classify": ["unknown", "create", "mutate", "advance"],
            "probe": ["create", "mutate", "advance"],
        },
        "approved_patterns": [{"method": "POST", "path": "/customers", "actor": "tester"}],
        "destructiveness": {"enabled_tags": ["read", "create", "mutate", "advance"], "disabled_tags": ["unknown", "terminal", "session_affecting"]},
        "entries": [
            {"id": "list", "method": "GET", "path": "/customers", "allow": True, "destructiveness": "read"},
            {"id": "create", "method": "POST", "path": "/customers", "allow": True, "destructiveness": "unknown"},
            {"id": "one", "method": "GET", "path": "/customers/{id}", "allow": True, "destructiveness": "read"},
            {"id": "unknown_get", "method": "GET", "path": "/legacy", "allow": True, "destructiveness": "unknown"},
            {"id": "term_get", "method": "GET", "path": "/nuke", "allow": True, "destructiveness": "terminal"},
            {"id": "sess_get", "method": "GET", "path": "/logout", "allow": True, "destructiveness": "session_affecting"},
        ],
    }


def test_openapi_template_matches_single_segment_only():
    assert match_path_template("/customers/{id}", "/customers/123")
    assert not match_path_template("/customers/{id}", "/customers/123/orders")


def test_documented_get_is_forwarded():
    verdict = decide(GatewayRequest(method="GET", host="127.0.0.1:8001", path="/customers"),
                     allowlist=sample_allowlist())
    assert verdict.action == "forwarded"


def test_get_tagged_unknown_requires_approval():
    """A GET is not assumed safe; `unknown` is treated as destructive (workflow
    §4 S5 steps 3 and 5; in-depth §10.1 step 7). [C] VAmPI `GET /createdb`."""
    verdict = decide(GatewayRequest(method="GET", host="127.0.0.1:8001", path="/legacy"),
                     allowlist=sample_allowlist())
    assert verdict.action == "blocked"
    assert verdict.reason == "approval_required"


def test_get_tagged_unknown_passes_only_in_classify_scope():
    al = sample_allowlist()
    al["approved_patterns"].append({"method": "GET", "path": "/legacy"})
    request = GatewayRequest(method="GET", host="127.0.0.1:8001", path="/legacy")

    assert decide(request, allowlist=al).action == "forwarded"  # approval_stage: classify

    al["approval_stage"] = "probe"
    blocked = decide(request, allowlist=al)
    assert blocked.action == "blocked"
    assert blocked.reason == "approval_required"


@pytest.mark.parametrize("tag", ["create", "mutate", "advance"])
def test_get_with_observed_effect_requires_approval(tag):
    """The observed effect overrides the method default (workflow §4 S5 step 3)."""
    al = sample_allowlist()
    al["entries"].append({"id": "eff_get", "method": "GET", "path": "/effect", "allow": True, "destructiveness": tag})
    verdict = decide(GatewayRequest(method="GET", host="127.0.0.1:8001", path="/effect"), allowlist=al)
    assert verdict.action == "blocked"


def test_pass_hosts_grant_nothing():
    """No tunnelling (DR13); `tunneled` is not a gateway_verdict (vocab 1.0.0)."""
    al = sample_allowlist()
    al["scope"]["pass_hosts"] = ["passthrough.example.test"]
    verdict = decide(GatewayRequest(method="GET", host="passthrough.example.test", path="/customers"),
                     allowlist=al)
    assert verdict.action == "blocked"
    assert verdict.reason == "out_of_scope_host"


def test_gateway_request_origin_defaults_to_system():
    assert GatewayRequest(method="GET", host="h", path="/").origin == "system"


def test_get_tagged_terminal_or_session_affecting_requires_approval():
    al = sample_allowlist()
    assert decide(GatewayRequest(method="GET", host="127.0.0.1:8001", path="/nuke"), allowlist=al).reason == "approval_required"
    assert decide(GatewayRequest(method="GET", host="127.0.0.1:8001", path="/logout"), allowlist=al).reason == "approval_required"


def test_write_requires_approved_pattern_and_ignores_header():
    verdict = decide(
        GatewayRequest(method="POST", host="127.0.0.1:8001", path="/customers", actor="other", headers={"x-range-approval": "true"}),
        allowlist=sample_allowlist(),
    )
    assert verdict.action == "blocked"
    assert verdict.reason == "write_requires_approval"


def test_approved_write_is_forwarded_from_config():
    verdict = decide(
        GatewayRequest(method="POST", host="127.0.0.1:8001", path="/customers", actor="tester"),
        allowlist=sample_allowlist(),
    )
    assert verdict.action == "forwarded"


def test_missing_approval_stage_or_scope_blocks_write():
    al = sample_allowlist()
    al.pop("approval_stage")
    verdict = decide(
        GatewayRequest(method="POST", host="127.0.0.1:8001", path="/customers", actor="tester", headers={"x-range-approval": "true"}),
        allowlist=al,
    )
    assert verdict.action == "blocked"
    assert verdict.reason == "write_requires_approval"


def test_undocumented_operation_is_blocked():
    verdict = decide(GatewayRequest(method="DELETE", host="127.0.0.1:8001", path="/customers/1"),
                     allowlist=sample_allowlist())
    assert verdict.action == "blocked"
    assert verdict.reason == "undocumented_operation"


def test_out_of_scope_host_is_blocked():
    verdict = decide(GatewayRequest(method="GET", host="example.com", path="/customers"),
                     allowlist=sample_allowlist())
    assert verdict.reason == "out_of_scope_host"


def test_missing_allowlist_fails_closed():
    assert decide(GatewayRequest(method="GET", host="127.0.0.1:8001", path="/customers")).action == "blocked"


def test_wildcard_approval_pattern_is_ignored_in_decide():
    allowlist = sample_allowlist()
    allowlist["approved_patterns"] = [{"method": "*", "path": "*"}]
    request = GatewayRequest(
        method="POST", host="127.0.0.1:8001", path="/customers",
        actor="tester", headers={"x-range-approval": "true"},
    )
    assert decide(request, allowlist=allowlist).reason == "write_requires_approval"


@pytest.mark.parametrize("bad_path", [
    "/customers/%2e%2e",
    "/customers/a%2f..%2fadmin",
    "/customers/%00",
    "/customers/%252e%252e",
    "/customers/%5c",
    "/customers/..",
    "/customers/a\\b",
    "/customers/a\x00b",
    "/customers/%1f",
    "/customers#fragment",
    "//customers",
])
def test_encoded_and_traversal_paths_are_blocked(bad_path):
    verdict = decide(
        GatewayRequest(method="GET", host="127.0.0.1:8001", path=bad_path),
        allowlist=sample_allowlist(),
    )
    assert verdict.action == "blocked"
    assert verdict.reason == "invalid_path"


def test_ordinary_percent_encoding_is_forwarded():
    verdict = decide(
        GatewayRequest(method="GET", host="127.0.0.1:8001", path="/customers/john%20doe"),
        allowlist=sample_allowlist(),
    )
    assert verdict.action == "forwarded"


def test_decide_scope_only_and_unknown_profile():
    cfg = {"scope": {"in_scope_hosts": ["127.0.0.1:8001"]}}
    ok = decide(
        GatewayRequest(method="DELETE", host="127.0.0.1:8001", path="/anything"),
        allowlist=None,
        config=cfg,
        profile="scope_only",
    )
    assert ok.action == "forwarded"

    bad_host = decide(
        GatewayRequest(method="GET", host="127.0.0.1:8002", path="/anything"),
        allowlist=None,
        config=cfg,
        profile="scope_only",
    )
    assert bad_host.action == "blocked"
    assert bad_host.reason == "out_of_scope_host"

    bad_path = decide(
        GatewayRequest(method="GET", host="127.0.0.1:8001", path="/users/%2e%2e"),
        allowlist=None,
        config=cfg,
        profile="scope_only",
    )
    assert bad_path.action == "blocked"
    assert bad_path.reason == "invalid_path"

    ks = decide(
        GatewayRequest(method="GET", host="127.0.0.1:8001", path="/ok"),
        allowlist=None,
        config={**cfg, "kill_switch": True},
        profile="scope_only",
    )
    assert ks.action == "blocked"
    assert ks.reason == "kill_switch"

    unknown_prof = decide(
        GatewayRequest(method="GET", host="127.0.0.1:8001", path="/ok"),
        allowlist=sample_allowlist(),
        config=cfg,
        profile="permissive",
    )
    assert unknown_prof.action == "blocked"
    assert unknown_prof.reason == "unknown_profile"


def test_load_config_validates_all_targets_and_rejects_wildcards(tmp_path):
    root = Path(__file__).resolve().parents[2]
    for target in ("crAPI", "custom", "shopflow", "tenantdesk"):
        cfg = load_config(root / "config" / target / "gateway.yaml")
        assert "max_concurrency" not in cfg.get("budgets", {})
        assert cfg["crawler"]["enabled"] is False
        assert cfg["crawler"]["policy_profile"] == "scope_only"
    assert load_config(root / "config" / "crAPI" / "gateway.yaml")["target_id"] == "crapi"

    bad_cfg = {
        "target_id": "t",
        "target": {"base_url": "http://127.0.0.1:8000"},
        "scope": {"in_scope_hosts": ["127.0.0.1:8000"]},
        "undocumented_policy": "block",
        "approved_patterns": [{"method": "*", "path": "/a"}],
    }
    bad_file = tmp_path / "gateway.yaml"
    bad_file.write_text(yaml.safe_dump(bad_cfg), encoding="utf-8")
    with pytest.raises(ValueError):
        load_config(bad_file)

    with pytest.raises(ValueError):
        validate_config({
            "target_id": "t",
            "target": {"base_url": "http://127.0.0.1:8000"},
            "scope": {"in_scope_hosts": ["127.0.0.1:8000"]},
            "undocumented_policy": "block",
            "destructiveness": {"enabled_tags": ["read", "create"]},
            "approval_scopes": {"probe": ["create", "terminal"]},
        })

    with pytest.raises(ValueError):
        validate_config({
            "target_id": "t",
            "target": {"base_url": "http://127.0.0.1:8000"},
            "scope": {"in_scope_hosts": ["127.0.0.1:8000"]},
            "undocumented_policy": "block",
            "crawler": {"enabled": "no", "policy_profile": "strict"},
        })


def test_runtime_budget_counts_only_forwarded_and_removes_concurrency():
    assert "max_concurrency" not in DEFAULT_BUDGETS
    now = [100.0]
    budget = RuntimeBudget(max_requests_per_run=2, rate_per_second=2, clock=lambda: now[0])
    assert budget.check() is None
    # Blocked requests do not consume budget:
    assert budget.forwarded_count == 0
    budget.record_forwarded()
    assert budget.check() is None
    budget.record_forwarded()
    # Both rate and max_requests exhausted after 2 forwarded:
    verdict = budget.check()
    assert verdict is not None and verdict.action == "blocked"


def test_file_kill_switch_on_when_exists_or_read_error(tmp_path, monkeypatch):
    sw_path = tmp_path / "kill.switch"
    ks = KillSwitch(file_path=sw_path)
    assert ks.is_enabled() is False
    sw_path.write_text("stop", encoding="utf-8")
    assert ks.is_enabled() is True
    sw_path.unlink()
    assert ks.is_enabled() is False

    def fail_stat(_self):
        raise PermissionError("unreadable")

    monkeypatch.setattr(Path, "stat", fail_stat)
    assert ks.is_enabled() is True


def test_file_kill_switch_symlink_loop_fails_closed(tmp_path):
    loop_a = tmp_path / "loop_a"
    loop_b = tmp_path / "loop_b"
    os.symlink(loop_b, loop_a)
    os.symlink(loop_a, loop_b)
    ks = KillSwitch(file_path=loop_a)
    assert ks.is_enabled() is True


def test_all_target_configs_build_allowlist_and_approved_patterns_match_routes():
    root = Path(__file__).resolve().parents[2]
    import sys
    sys.path.insert(0, str(root / "lab-apps"))
    from custom_1.shopflow import app as shopflow_app
    from custom_1.tenantdesk import app as tenantdesk_app

    specs = {
        "crAPI": json.loads((root / "lab-apps" / "crAPI" / "docs" / "openapi-spec" / "crapi-openapi-spec.json").read_text(encoding="utf-8")),
        "custom": json.loads((root / "lab-apps" / "custom" / "docs" / "openapi.json").read_text(encoding="utf-8")),
        "shopflow": shopflow_app.openapi(),
        "tenantdesk": tenantdesk_app.openapi(),
    }

    for target, spec in specs.items():
        cfg = load_config(root / "config" / target / "gateway.yaml")
        assert "approval_stage" not in cfg
        allowlist = build_allowlist(spec, cfg)
        assert allowlist["allowlist_hash"]

        routes = {
            (method.upper(), path)
            for path, methods in spec.get("paths", {}).items()
            if isinstance(methods, dict)
            for method in methods
            if method.lower() in {"get", "post", "put", "patch", "delete", "options", "head"}
        }
        routes.update(
            (str(extra["method"]).upper(), str(extra["path"]))
            for extra in (cfg.get("extra_methods") or [])
        )
        for pattern in cfg.get("approved_patterns") or []:
            key = (str(pattern["method"]).upper(), str(pattern["path"]))
            assert key in routes, f"{target}: approved_patterns entry {key} not in spec or extra_methods"


# --- DR37: crawler unsafe-method guard under the host-only scope_only profile ---

def _crawler_cfg(**crawler):
    return {"scope": {"in_scope_hosts": ["127.0.0.1:8001"]}, "crawler": crawler}


def _scope_only(method, path, cfg):
    return decide(GatewayRequest(method=method, host="127.0.0.1:8001", path=path),
                  allowlist=None, config=cfg, profile="scope_only")


@pytest.mark.parametrize("path", ["/logout", "/account/delete", "/api/v2/user/reset-password", "/users/1/role", "/orders/7/Cancel"])
def test_scope_only_blocks_unsafe_methods_on_destructive_tokens(path):
    verdict = _scope_only("POST", path, _crawler_cfg())
    assert verdict.action == "blocked"
    assert verdict.reason == "crawler_destructive_token"


def test_scope_only_destructive_tokens_are_words_not_substrings():
    # "roles" and "cancellation" are different words from "role" and "cancel".
    assert _scope_only("POST", "/roles-overview/cancellation-policy", _crawler_cfg()).action == "forwarded"


def test_scope_only_safe_methods_ignore_tokens():
    assert _scope_only("GET", "/logout", _crawler_cfg()).action == "forwarded"


def test_scope_only_configured_token_list_replaces_default():
    cfg = _crawler_cfg(blocked_unsafe_tokens=["archive"])
    assert _scope_only("POST", "/docs/archive", cfg).reason == "crawler_destructive_token"
    assert _scope_only("POST", "/logout", cfg).action == "forwarded"


def test_scope_only_unsafe_methods_block_switch():
    cfg = _crawler_cfg(unsafe_methods="block")
    verdict = _scope_only("POST", "/search", cfg)
    assert verdict.action == "blocked"
    assert verdict.reason == "crawler_unsafe_method_blocked"
    assert _scope_only("GET", "/search", cfg).action == "forwarded"


def test_scope_only_unknown_unsafe_methods_value_fails_closed():
    assert _scope_only("POST", "/search", _crawler_cfg(unsafe_methods="maybe")).reason == "crawler_unsafe_method_blocked"


def test_crawler_unsafe_budget_is_separate_and_fails_closed():
    budget = RuntimeBudget.for_crawler_unsafe({"budgets": {"max_unsafe_requests": 2}})
    assert budget.check() is None
    budget.record_forwarded()
    budget.record_forwarded()
    exhausted = budget.check()
    assert exhausted is not None and exhausted.reason == "budget_crawler_unsafe_requests"
    missing = RuntimeBudget.for_crawler_unsafe({}).check()
    assert missing is not None and missing.reason == "budget_crawler_unsafe_requests"
    assert RuntimeBudget(max_requests_per_run=0).check() is None  # run-wide 0 still means "no cap"


# --- DR11, DR13, DR37, DR40: config validation ---

def _base_cfg(**extra):
    return {
        "target_id": "t",
        "target": {"base_url": "http://127.0.0.1:8000"},
        "scope": {"in_scope_hosts": ["127.0.0.1:8000"]},
        "undocumented_policy": "block",
        **extra,
    }


@pytest.mark.parametrize("cfg", [
    _base_cfg(state_restoration={"type": "http", "path": "/reset"}),
    _base_cfg(isolation={"mode": "fresh_objects", "state_restoration": {"type": "command"}}),
])
def test_state_restoration_rejected(cfg):
    with pytest.raises(ValueError, match="state_restoration"):
        validate_config(cfg)


@pytest.mark.parametrize("mode", ["restoration", "reset", ""])
def test_unknown_isolation_mode_rejected(mode):
    with pytest.raises(ValueError, match="isolation.mode"):
        validate_config(_base_cfg(isolation={"mode": mode}))


@pytest.mark.parametrize("mode", ["fresh_objects", "read_only"])
def test_documented_isolation_modes_accepted(mode):
    validate_config(_base_cfg(isolation={"mode": mode, "allowed_executables": []}))


def test_non_empty_pass_hosts_rejected():
    cfg = _base_cfg()
    cfg["scope"]["pass_hosts"] = ["other.example.test"]
    with pytest.raises(ValueError, match="pass_hosts"):
        validate_config(cfg)


@pytest.mark.parametrize("crawler, message", [
    ({"enabled": False, "policy_profile": "scope_only", "unsafe_methods": "sometimes"}, "unsafe_methods"),
    ({"enabled": False, "policy_profile": "scope_only", "api_permission_discovery": True}, "api_permission_discovery"),
    ({"enabled": True, "policy_profile": "scope_only", "blocked_unsafe_tokens": "logout"}, "blocked_unsafe_tokens"),
    ({"enabled": True, "policy_profile": "scope_only", "budgets": {"max_unsafe_requests": -1}}, "max_unsafe_requests"),
])
def test_crawler_config_rejected(crawler, message):
    with pytest.raises(ValueError, match=message):
        validate_config(_base_cfg(crawler=crawler))


def test_allowlist_no_longer_carries_pass_hosts():
    allowlist = build_allowlist({"operations": []}, _base_cfg())
    assert "pass_hosts" not in allowlist["scope"]
