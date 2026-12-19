#!/usr/bin/env python3
"""Build a WSTG-style manual authorization checklist from the public policy."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--policy", type=Path, default=Path("lab-apps/custom_1/docs/shopflow/access_policy_shopflow.yaml"))
    p.add_argument("--out", type=Path, required=True)
    args = p.parse_args()
    source = args.policy if args.policy.is_absolute() else ROOT / args.policy
    target = args.out if args.out.is_absolute() else ROOT / args.out
    doc = yaml.safe_load(source.read_text(encoding="utf-8"))
    rules = doc.get("apps", {}).get("shopflow", {}).get("rules", [])
    rows = []
    for rule in rules:
        operation = str(rule.get("op", ""))
        method, _, path = operation.partition(" ")
        for decision in ("allow", "deny"):
            for cell in rule.get(decision, []) or []:
                role = str(cell.get("role", ""))
                if role == "anonymous":
                    continue  # broken authentication is outside the declared benchmark scope
                rows.append({
                    "check_id": f"B1-{len(rows) + 1:04d}", "baseline": "B1-manual-wstg",
                    "app": "shopflow", "method": method, "path": path,
                    "actor_role": role, "relation": cell.get("relation"),
                    "tenant_scope": cell.get("tenant_scope"),
                    "expected_policy": "allow" if decision == "allow" else "deny",
                    "policy_rule_id": rule.get("id"),
                    "review": {"status": "not_run", "reviewer": None,
                               "observed_status": None, "decision": None, "notes": None},
                })
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("".join(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n" for row in rows), encoding="utf-8")
    print(json.dumps({"checklist": str(target), "checks": len(rows), "source_policy": str(source)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
