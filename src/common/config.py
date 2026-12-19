"""Load and validate the central configuration file, ``config/<target>/config.yaml``."""
from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml


def load_config(path: str | Path) -> dict[str, Any]:
    """Load and validate a target's central configuration file."""
    config_path = Path(path)
    if not config_path.is_file():
        raise FileNotFoundError(f"Config not found: {config_path}")
    try:
        value = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, yaml.YAMLError) as exc:
        raise ValueError(f"Cannot load config {config_path}: {exc}") from exc
    if not isinstance(value, dict):
        raise ValueError("Config root must be a YAML mapping")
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
    deleted = sorted(key for key in DELETED_KEYS if key in config)
    if deleted:
        # Fail closed: a deleted key left in the file would suggest a control that no longer exists.
        raise ValueError(f"deleted config keys: {', '.join(deleted)}; "
                         "send rules are fixed per stage in send_policy.py; use excluded_operations to never send an operation")
    if config.get("undocumented_policy") not in {"block", "allow_and_flag"}:
        raise ValueError("undocumented_policy is required: block | allow_and_flag")
    if scope.get("pass_hosts"):
        # No tunnelling: the engine ignores pass_hosts, so a non-empty list
        # would only suggest a bypass that does not exist.
        raise ValueError("scope.pass_hosts is not supported; remove it")
    _reject_state_restoration(config)
    isolation = config.get("isolation")
    if isolation is not None:
        if not isinstance(isolation, dict):
            raise ValueError("isolation must be a mapping")
        mode = isolation.get("mode", "fresh_objects")
        if mode not in _ISOLATION_MODES:
            raise ValueError("isolation.mode must be fresh_objects | read_only (no reset of the target is assumed)")
        executables = isolation.get("allowed_executables", [])
        if not isinstance(executables, list) or not all(isinstance(item, str) and item for item in executables):
            raise ValueError("isolation.allowed_executables must be a list of executable names")

    budgets = config.get("budgets") or {}
    if not isinstance(budgets, dict):
        raise ValueError("budgets must be a mapping")
    cap = budgets.get("max_requests_per_run")
    if cap is not None and (isinstance(cap, bool) or not isinstance(cap, int) or cap < 0):
        raise ValueError("budgets.max_requests_per_run must be a non-negative integer or null (uncapped)")

    crawler = config.get("crawler")
    if crawler is not None:
        if not isinstance(crawler, dict):
            raise ValueError("crawler must be a mapping")
        if not isinstance(crawler.get("enabled"), bool):
            raise ValueError("crawler.enabled must be a boolean")
        if crawler.get("policy_profile") != "scope_only":
            raise ValueError("crawler.policy_profile must be 'scope_only'")
        if crawler.get("unsafe_methods", "allow") not in {"allow", "block"}:
            raise ValueError("crawler.unsafe_methods must be allow | block")
        discovery = crawler.get("api_permission_discovery", False)
        if not isinstance(discovery, bool):
            raise ValueError("crawler.api_permission_discovery must be a boolean")
        if discovery and not crawler["enabled"]:
            raise ValueError("crawler.api_permission_discovery requires crawler.enabled: discovery runs inside the crawl")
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

# Keys that no longer exist; a file that still holds one is refused.
DELETED_KEYS = frozenset({"approval_scopes", "approved_patterns", "operation_overrides", "destructiveness"})


def _reject_state_restoration(value: Any, location: str = "config") -> None:
    """Refuse ``state_restoration`` anywhere in the file: no run may count on a reset of the target."""
    if isinstance(value, dict):
        for key, child in value.items():
            if str(key) == "state_restoration":
                raise ValueError(f"{location}.state_restoration is not supported: no run may count on a reset of the target")
            _reject_state_restoration(child, f"{location}.{key}")
    elif isinstance(value, list):
        for index, child in enumerate(value):
            _reject_state_restoration(child, f"{location}[{index}]")
