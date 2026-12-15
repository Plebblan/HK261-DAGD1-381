"""Load and validate target-specific gateway YAML configuration."""
from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml


def load_config(path: str | Path) -> dict[str, Any]:
    """Load a YAML mapping from a target's gateway.yaml."""
    config_path = Path(path)
    if not config_path.is_file():
        raise FileNotFoundError(f"Config not found: {config_path}")
    try:
        value = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, yaml.YAMLError) as exc:
        raise ValueError(f"Cannot load gateway config {config_path}: {exc}") from exc
    if not isinstance(value, dict):
        raise ValueError("Gateway config root must be a YAML mapping")
    validate_config(value)
    return value


def validate_config(config: dict[str, Any]) -> None:
    """Fail closed when the target scope or shadow-API policy is unspecified."""
    target = config.get("target") or {}
    if not config.get("target_id"):
        raise ValueError("target_id is required")
    if not isinstance(target.get("base_url"), str) or not target["base_url"]:
        raise ValueError("target.base_url is required")
    scope = config.get("scope") or {}
    hosts = scope.get("in_scope_hosts")
    if not isinstance(hosts, list) or not hosts or not all(isinstance(host, str) and host for host in hosts):
        raise ValueError("scope.in_scope_hosts must be a non-empty list")
    if config.get("undocumented_policy") not in {"block", "hold", "allow_and_flag"}:
        raise ValueError("undocumented_policy is required: block | hold | allow_and_flag")
    if scope.get("pass_hosts"):
        # No tunnelling (DR13); the engine ignores pass_hosts, so a non-empty list
        # would only suggest a bypass that does not exist.
        raise ValueError("scope.pass_hosts is not supported; remove it")
    _reject_state_restoration(config)
    isolation = config.get("isolation")
    if isolation is not None:
        if not isinstance(isolation, dict):
            raise ValueError("isolation must be a mapping")
        mode = isolation.get("mode", "fresh_objects")
        if mode not in _ISOLATION_MODES:
            raise ValueError("isolation.mode must be fresh_objects | read_only (no reset is assumed, DR11)")
        executables = isolation.get("allowed_executables", [])
        if not isinstance(executables, list) or not all(isinstance(item, str) and item for item in executables):
            raise ValueError("isolation.allowed_executables must be a list of executable names")

    approved_patterns = config.get("approved_patterns") or []
    if not isinstance(approved_patterns, list):
        raise ValueError("approved_patterns must be a list")
    for idx, pattern in enumerate(approved_patterns):
        if not isinstance(pattern, dict):
            raise ValueError(f"approved_patterns[{idx}] must be a mapping")
        method = str(pattern.get("method", "")).strip()
        path = str(pattern.get("path", "")).strip()
        if not method or method == "*":
            raise ValueError(f"approved_patterns[{idx}].method must not be empty or '*'")
        if not path or path == "*":
            raise ValueError(f"approved_patterns[{idx}].path must not be empty or '*'")

    approval_scopes = config.get("approval_scopes")
    if approval_scopes is not None:
        if not isinstance(approval_scopes, dict):
            raise ValueError("approval_scopes must be a mapping")
        destructiveness_cfg = config.get("destructiveness") or {}
        enabled_tags = set(destructiveness_cfg.get("enabled_tags", []))
        probe_scope = approval_scopes.get("probe")
        if probe_scope is not None:
            if not isinstance(probe_scope, list):
                raise ValueError("approval_scopes.probe must be a list")
            extra_tags = set(probe_scope) - enabled_tags
            if extra_tags:
                raise ValueError(
                    f"approval_scopes.probe contains tags outside destructiveness.enabled_tags: {sorted(extra_tags)}"
                )

    crawler = config.get("crawler")
    if crawler is not None:
        if not isinstance(crawler, dict):
            raise ValueError("crawler must be a mapping")
        if not isinstance(crawler.get("enabled"), bool):
            raise ValueError("crawler.enabled must be a boolean")
        if crawler.get("policy_profile") != "scope_only":
            raise ValueError("crawler.policy_profile must be 'scope_only'")
        if crawler.get("unsafe_methods", "allow") not in {"allow", "block"}:
            raise ValueError("crawler.unsafe_methods must be allow | block (DR37)")
        discovery = crawler.get("api_permission_discovery", False)
        if not isinstance(discovery, bool):
            raise ValueError("crawler.api_permission_discovery must be a boolean")
        if discovery and not crawler["enabled"]:
            raise ValueError("crawler.api_permission_discovery requires crawler.enabled (DR40)")
        tokens = crawler.get("blocked_unsafe_tokens")
        if tokens is not None and (
            not isinstance(tokens, list) or not all(isinstance(item, str) and item for item in tokens)
        ):
            raise ValueError("crawler.blocked_unsafe_tokens must be a list of non-empty strings")
        crawler_budgets = crawler.get("budgets") or {}
        if not isinstance(crawler_budgets, dict):
            raise ValueError("crawler.budgets must be a mapping")
        cap = crawler_budgets.get("max_unsafe_requests")
        if cap is not None and (isinstance(cap, bool) or not isinstance(cap, int) or cap < 0):
            raise ValueError("crawler.budgets.max_unsafe_requests must be a non-negative integer")


_ISOLATION_MODES = {"fresh_objects", "read_only"}


def _reject_state_restoration(value: Any, location: str = "config") -> None:
    """DR11 (2026-12-14): restoration is Phase 2; no run may count on a reset."""
    if isinstance(value, dict):
        for key, child in value.items():
            if str(key) == "state_restoration":
                raise ValueError(f"{location}.state_restoration is not supported in Phase 1 (DR11)")
            _reject_state_restoration(child, f"{location}.{key}")
    elif isinstance(value, list):
        for index, child in enumerate(value):
            _reject_state_restoration(child, f"{location}[{index}]")
