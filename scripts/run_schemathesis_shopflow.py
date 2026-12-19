#!/usr/bin/env python3
"""Run bounded, read-only Schemathesis fuzzing against ShopFlow via gateway."""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lab-apps/custom_1/cyber-range"))
import run_trace  # noqa: E402

GATEWAY = "http://127.0.0.1:8102"


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--run-id", required=True)
    p.add_argument("--openapi", required=True, type=Path)
    p.add_argument("--out-dir", required=True, type=Path)
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--max-examples", type=int, default=5, help="per GET operation")
    a = p.parse_args()
    if a.max_examples < 1 or a.max_examples > 100:
        p.error("--max-examples must be between 1 and 100")
    spec_path = a.openapi if a.openapi.is_absolute() else ROOT / a.openapi
    out_dir = a.out_dir if a.out_dir.is_absolute() else ROOT / a.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    source = json.loads(spec_path.read_text(encoding="utf-8"))
    readonly = dict(source)
    readonly["paths"] = {
        path: {"get": item["get"]}
        for path, item in source.get("paths", {}).items()
        if item.get("get") and not path.startswith("/_lab/")
    }
    readonly_path = out_dir / "openapi-readonly.json"
    readonly_path.write_text(json.dumps(readonly, indent=2) + "\n", encoding="utf-8")

    action, _ = run_trace.ROUTES.match("shopflow", "POST", "/auth/login")
    login_headers = {
        "x-runtrace-actor": "actor-cathy", "x-lab-run-id": a.run_id,
        "x-lab-sequence-id": "B4-auth", "x-lab-operation-id": action["id"],
        "x-lab-valid-request": "true",
    }
    status, response = run_trace.http(
        GATEWAY, "POST", "/auth/login",
        {"username": "cathy", "password": "pw-cathy"}, login_headers,
    )
    if status != 200 or not isinstance(response, dict) or not response.get("token"):
        raise SystemExit(f"ShopFlow login through gateway failed: HTTP {status}")
    token = response["token"]

    command = [
        str(ROOT / ".venv/bin/st"), "run", str(readonly_path), "--url", GATEWAY,
        "--phases", "fuzzing", "--mode", "negative",
        "--max-examples", str(a.max_examples), "--seed", str(a.seed),
        "--rate-limit", "5/s", "--request-timeout", "10",
        "--header", f"Authorization: Bearer {token}",
        "--header", "x-runtrace-actor: actor-cathy",
        "--header", f"x-lab-run-id: {a.run_id}",
        "--header", "x-lab-sequence-id: B4-schemathesis",
        "--header", "x-lab-valid-request: true",
        "--report", "json", "--report-json-path", str(out_dir / "schemathesis-report.json"),
        "--report-dir", str(out_dir / "report-files"),
    ]
    metadata = {
        "run_id": a.run_id, "app": "shopflow", "baseline": "B4",
        "seed": a.seed, "max_examples_per_operation": a.max_examples,
        "phase": "fuzzing", "mode": "negative", "methods": ["GET"],
        "gateway_url": GATEWAY,
        "note": "Read-only schema fuzzing; OpenAPI labels are not ground-truth findings.",
        "command": ["st", "run", str(readonly_path), "--url", GATEWAY,
                    "--phases", "fuzzing", "--mode", "negative",
                    "--max-examples", str(a.max_examples), "--seed", str(a.seed),
                    "--rate-limit", "5/s"],
    }
    (out_dir / "manifest.json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    # Do not print the command: it contains a short-lived synthetic lab bearer token.
    return subprocess.run(command, cwd=ROOT).returncode


if __name__ == "__main__":
    raise SystemExit(main())
