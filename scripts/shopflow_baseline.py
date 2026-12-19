#!/usr/bin/env python3
"""Run read-only ShopFlow baselines B2 (role matrix) or B3 (random stateless).

Inputs come from the public OpenAPI and seeded lab actors/objects. Ground-truth
labels are not loaded here; use the offline evaluator only after execution.
All API requests are sent to the loopback Safety Gateway.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lab-apps/custom_1/cyber-range"))
import run_trace  # noqa: E402

GATEWAY = "http://127.0.0.1:8102"
ACTORS = {
    "customer": [("actor-cathy", "cathy"), ("actor-carl", "carl"), ("actor-chris", "chris")],
    "staff": [("actor-sam", "sam"), ("actor-steve", "steve")],
    "merchant_admin": [("actor-olga", "olga"), ("actor-greta", "greta")],
}


def gateway_headers(run_id: str, sequence: str, actor: str, operation_id: str | None = None):
    value = {
        "x-runtrace-actor": actor, "x-lab-run-id": run_id,
        "x-lab-sequence-id": sequence, "x-lab-valid-request": "true",
    }
    if operation_id:
        value["x-lab-operation-id"] = operation_id
    return value


def login(actor_id: str, username: str, run_id: str, n: int) -> str:
    action, _ = run_trace.ROUTES.match("shopflow", "POST", "/auth/login")
    headers = gateway_headers(run_id, f"login-{n}", actor_id, action["id"])
    status, body = run_trace.http(
        GATEWAY, "POST", "/auth/login",
        {"username": username, "password": f"pw-{username}"}, headers,
    )
    if status != 200 or not isinstance(body, dict) or not body.get("token"):
        raise RuntimeError(f"gateway login failed for {actor_id}: HTTP {status}")
    return body["token"]


def read_operations(openapi: dict):
    result = []
    for template, path_item in openapi.get("paths", {}).items():
        operation = path_item.get("get")
        if not operation or template.startswith("/_lab/"):
            continue
        result.append((template, operation))
    return result


def make_random_path(template: str, rng: random.Random):
    pools = {
        "order_id": [7001, 7002, 7003, 7004, 7005, 0, 999999],
        "product_id": [501, 502, 601, 0, 999999],
        "refund_id": [9001, 9002, 1, 999999],
    }
    names = re.findall(r"\{([^}]+)\}", template)
    path = template
    for name in names:
        value = rng.choice(pools.get(name, [1, 0, 999999]))
        path = path.replace("{" + name + "}", quote(str(value), safe=""))
    return path


def build_cases(mode: str, operations: list, rng: random.Random, budget: int):
    if mode == "B2":
        fixed = []
        for role, users in ACTORS.items():
            for actor_id, username in users:
                for order_id in (7001, 7002, 7003, 7004, 7005):
                    fixed.append((actor_id, username, "GET", f"/orders/{order_id}", "get_order"))
                for path, op_id in (("/products", "list_products"),
                                    ("/coupons", "list_coupons"),
                                    ("/reports/sales", "sales_report")):
                    fixed.append((actor_id, username, "GET", path, op_id))
        return fixed[:budget]

    cases = []
    allowed_users = [item for group in ACTORS.values() for item in group]
    by_operation = [(path, op) for path, op in operations if op.get("operationId")]
    if not by_operation:
        raise RuntimeError("OpenAPI contains no GET operations with operationId")
    for _ in range(budget):
        actor_id, username = rng.choice(allowed_users)
        template, operation = rng.choice(by_operation)
        cases.append((actor_id, username, "GET", make_random_path(template, rng), operation["operationId"]))
    return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", choices=("B2", "B3"), required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--openapi", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--budget", type=int, default=100)
    args = parser.parse_args()
    if args.budget < 1 or args.budget > 1000:
        parser.error("--budget must be between 1 and 1000")
    spec_path = args.openapi if args.openapi.is_absolute() else ROOT / args.openapi
    out_dir = args.out_dir if args.out_dir.is_absolute() else ROOT / args.out_dir
    openapi = json.loads(spec_path.read_text(encoding="utf-8"))
    rng = random.Random(args.seed)
    cases = build_cases(args.baseline, read_operations(openapi), rng, args.budget)
    out_dir.mkdir(parents=True, exist_ok=True)
    tokens = {}
    evidence_path = out_dir / "requests.jsonl"
    total_denied = 0
    start = time.monotonic()
    with evidence_path.open("w", encoding="utf-8") as stream:
        for index, (actor_id, username, method, path, operation_id) in enumerate(cases, 1):
            if actor_id not in tokens:
                tokens[actor_id] = login(actor_id, username, args.run_id, index)
            sequence = f"{args.baseline}-{index:06d}"
            headers = gateway_headers(args.run_id, sequence, actor_id, operation_id)
            headers["x-lab-case-id"] = f"{args.baseline}-{index:06d}"
            t0 = time.monotonic()
            status, body = run_trace.http(
                GATEWAY, method, path, headers=headers, token=tokens[actor_id],
            )
            denied = run_trace.gateway_denied(status, body)
            total_denied += int(denied)
            row = {
                "run_id": args.run_id, "app": "shopflow", "baseline": args.baseline,
                "case_id": f"{args.baseline}-{index:06d}", "seed": args.seed,
                "actor": actor_id, "operation_id": operation_id,
                "request": {"method": method, "path": path},
                "response": {"status": status, "body": run_trace.redact_payload(body)},
                "gateway_denied": denied,
                "elapsed_ms": round((time.monotonic() - t0) * 1000, 2),
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
            row["raw_hash"] = hashlib.sha256(json.dumps(row, sort_keys=True).encode()).hexdigest()
            stream.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")
            print(f"{index:04d}/{len(cases)} {actor_id} {method} {path} -> {status}"
                  f"{' [gateway blocked]' if denied else ''}")

    summary = {
        "run_id": args.run_id, "app": "shopflow", "baseline": args.baseline,
        "seed": args.seed, "request_budget": args.budget, "requests": len(cases),
        "gateway_denials": total_denied, "elapsed_seconds": round(time.monotonic() - start, 2),
        "evidence": str(evidence_path),
        "note": "Read-only requests generated from public OpenAPI and seeded actor IDs; no ground-truth labels loaded.",
    }
    (out_dir / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
