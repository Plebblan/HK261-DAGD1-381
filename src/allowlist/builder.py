"""Generate immutable, per-target allowlists from normalized OpenAPI and config.

OpenAPI establishes which operations are documented; it does not establish
roles, ownership, business rules, or permission to execute destructive writes.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any, Mapping

from src.common.config import load_config
from src.spec.loader import load_spec


class AllowlistBuildError(ValueError):
    """Target configuration is incomplete or unsafe."""


# What the gateway does with a request to an operation the spec does not document.
UNDOCUMENTED_POLICIES = frozenset({"block", "allow_and_flag"})


def _operations(spec: Any) -> list[dict[str, Any]]:
    """Allowlist entries for every spec operation, sorted by path, method and id."""
    normalized = spec.to_dict() if hasattr(spec, "to_dict") else spec
    result = []
    for item in normalized.get("operations", []):
        # Presence in the spec documents an operation; it never authorizes a write.
        result.append({
            "id": item["operation_id"],
            "operation_id": item["operation_id"],
            "method": str(item["method"]).upper(),
            "path": item.get("route_template", item.get("path")),
            "source": "spec",
        })
    return sorted(result, key=lambda row: (row["path"], row["method"], row["id"]))


def build_allowlist(spec: Any, config: Mapping[str, Any]) -> dict[str, Any]:
    """Spec operations + the scope keys of the configuration file → the allowlist.

    Only what decides whether a request is in scope is copied: target, in-scope
    hosts, undocumented policy, ``extra_methods`` and ``excluded_operations``.
    No destructiveness, tags, approvals, rates or caps.
    """
    target = config.get("target") or {}
    target_id = config.get("target_id") or target.get("id")
    base_url = target.get("base_url")
    scope = config.get("scope") or {}
    hosts = scope.get("in_scope_hosts") or []
    undocumented_policy = config.get("undocumented_policy")
    if not isinstance(target_id, str) or not target_id.strip():
        raise AllowlistBuildError("target_id is required")
    if not isinstance(base_url, str) or not base_url.strip():
        raise AllowlistBuildError("target.base_url is required")
    if not isinstance(hosts, list) or not hosts or not all(isinstance(h, str) and h for h in hosts):
        raise AllowlistBuildError("scope.in_scope_hosts must explicitly list host[:port] values")
    if undocumented_policy not in UNDOCUMENTED_POLICIES:
        raise AllowlistBuildError("undocumented_policy is required: block | allow_and_flag")
    extra_methods = []
    for index, extra in enumerate(config.get("extra_methods") or []):
        if not isinstance(extra, Mapping) or not str(extra.get("method", "")).strip() or not str(extra.get("path", "")).strip():
            raise AllowlistBuildError(f"extra_methods[{index}] needs method and path")
        method, path = str(extra["method"]).strip().upper(), str(extra["path"]).strip()
        if method == "*" or path == "*":
            raise AllowlistBuildError(f"extra_methods[{index}] must not use '*'")
        item = {"id": extra.get("id") or f"{method} {path}", "method": method, "path": path}
        if extra.get("host"):
            item["host"] = str(extra["host"])
        extra_methods.append(item)
    excluded = config.get("excluded_operations") or []
    if not isinstance(excluded, list) or not all(isinstance(item, str) and item.strip() for item in excluded):
        raise AllowlistBuildError("excluded_operations must be a list of operation_id or 'METHOD /path' strings")

    payload = {
        "schema_version": 2,
        "target_id": target_id,
        "target": {"base_url": base_url},
        "scope": {"in_scope_hosts": list(hosts), "out_of_scope_default": "block"},
        "undocumented_policy": undocumented_policy,
        "extra_methods": extra_methods,
        "excluded_operations": sorted(excluded),
        "entries": _operations(spec),
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    payload["allowlist_hash"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return payload


def main() -> None:
    """Command line: build one target's allowlist and write it to ``--output``."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--openapi", required=True, help="Path to this target's OpenAPI JSON/YAML")
    parser.add_argument("--config", required=True, help="Path to config/<target>/config.yaml")
    parser.add_argument("--output", required=True, help="Run-scoped allowlist.generated.json destination")
    args = parser.parse_args()
    spec = load_spec(args.openapi)
    config = load_config(args.config)
    generated = build_allowlist(spec, config)
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(generated, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Generated {len(generated['entries'])} operations for {generated['target_id']} at {output}")


if __name__ == "__main__":
    main()
