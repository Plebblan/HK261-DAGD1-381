"""S6 assemble-and-freeze stage: build ``model_v1`` from the build-phase outputs and freeze it.

Traffic-free. Writes ``artifacts/model/model_v1.json`` (canonical JSON),
stores the same payload as a model version of the run, and writes
``model_report.json`` and ``review_entries.json``. A version that already
exists for the run is never replaced.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from src.common.hashing import sha256_hex
from src.common.runfiles import artifacts_dir, read_json, read_jsonl, write_json
from src.inventory.loader import load_inventory
from src.model import assemble
from src.pipeline.context import RunContext, StageResult
from src.store.contracts import CONTRACT_VERSIONS

MODEL_VERSION = "model_v1"           # first and, in this build, only version of a run
NORMALIZATION_VERSION = "1"          # volatile-mask and leaf-path rules the oracle compares with


def _successes(ctx: RunContext) -> list[dict[str, Any]]:
    """Build-phase 2xx responses of the run (logins excluded)."""
    rows = []
    for event in ctx.store.get_events(run_id=ctx.run_id):
        sequence = str(event.get("sequence_id") or "")
        status = event.get("status")
        if event.get("origin") == "system" and sequence.startswith("b-") and not sequence.startswith("b-auth-") \
                and isinstance(status, int) and 200 <= status < 300:
            rows.append(event)
    return rows


def canonical_bytes(model: Any) -> bytes:
    """Canonical JSON of a model: sorted keys, no whitespace, one final newline."""
    return (json.dumps(model, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")


def assemble_model(*, run_id: str, inventory: Any, resources: Any, feedback: list, planted: list, projections: list,
                   successes: list, hashes: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """The model payload and its review entries, from the stage inputs."""
    actors = assemble.build_actors(inventory)
    resource_map = assemble.build_resources(resources, feedback)
    permissions = assemble.build_permissions(actors, resource_map["operations"], inventory.business_rules, successes)
    bindings, rules, conflicts = assemble.build_bindings(planted, projections, inventory.business_rules, actors)
    overrides = dict(getattr(inventory.business_rules, "safe_status_overrides", {}) or {})
    model = {
        "schema": "model", "schema_version": CONTRACT_VERSIONS["model"], "model_version": MODEL_VERSION, "run_id": run_id,
        "actors": actors, "resources": resource_map,
        "access_policy": {"operation_permissions": permissions, "object_bindings": bindings, "ownership_rules": rules,
                          "safe_status_overrides": {op: list(codes) for op, codes in sorted(overrides.items())}},
        "sensitive_pattern": assemble.SENSITIVE_PATTERN.pattern,
        "conflicts": conflicts, "normalization_version": NORMALIZATION_VERSION, **hashes,
    }
    return model, assemble.review_entries(bindings, rules, permissions, conflicts)


def stage_assemble_freeze(ctx: RunContext) -> StageResult:
    """Assemble the model from S1–S5 outputs and the inventory, then freeze it as ``model_v1``."""
    artifacts = Path(ctx.run_dir) / "artifacts"
    out = artifacts_dir(ctx.run_dir, "model")
    target = out / f"{MODEL_VERSION}.json"
    if target.exists():
        raise FileExistsError(f"{MODEL_VERSION} already exists for run {ctx.run_id}")
    inventory = load_inventory(Path(ctx.inputs["inventory"]))
    tags = read_json(artifacts / "infer" / "tags.json", {}) or {}
    hashes = {"tags_hash": tags.get("tags_hash"), "allowlist_hash": (ctx.allowlist or {}).get("allowlist_hash"),
              "hints_hash": inventory.hints_hash(), "inventory_hash": inventory.inventory_hash()}
    model, review = assemble_model(
        run_id=ctx.run_id, inventory=inventory, resources=read_json(artifacts / "resources.json", {}) or {},
        feedback=read_jsonl(artifacts / "plant" / "resource_feedback.jsonl") + read_jsonl(artifacts / "infer" / "resource_feedback.jsonl"),
        planted=read_jsonl(artifacts / "plant" / "planted.jsonl"), projections=read_jsonl(artifacts / "infer" / "projections.jsonl"),
        successes=_successes(ctx), hashes=hashes,
    )
    payload = canonical_bytes(model)
    digest = sha256_hex(payload)
    target.write_bytes(payload)
    ctx.store.put_model(model_name=ctx.run_id, version=MODEL_VERSION, payload=model, reason=f"initial_freeze sha256={digest}")
    ctx.store.set_model_version(run_id=ctx.run_id, model_version=MODEL_VERSION)
    write_json(out / "review_entries.json", {"entries": review})
    bindings = model["access_policy"]["object_bindings"]
    tiers: dict[str, int] = {}
    for rule in model["access_policy"]["ownership_rules"].values():
        tiers[rule["tier"]] = tiers.get(rule["tier"], 0) + 1
    cells: dict[str, int] = {}
    for row in model["access_policy"]["operation_permissions"].values():
        for cell in row.values():
            key = f"{cell['value']}:{cell['source']}"
            cells[key] = cells.get(key, 0) + 1
    report = {"sha256": digest, "types_bound": sorted(bindings), "tiers": tiers, "permission_cells": cells,
              "tenant_bound": sorted(r for r, b in bindings.items() if (b.get("tenant") or {}).get("value") is True),
              "conflicts": len(model["conflicts"]), "review_entries": len(review)}
    write_json(out / "model_report.json", report)
    return StageResult("assemble_freeze", outputs={"model": str(target)},
                       metrics={"model_version": MODEL_VERSION, "sha256": digest, "types": len(bindings),
                                "conflicts": len(model["conflicts"]), "review_entries": len(review)})
