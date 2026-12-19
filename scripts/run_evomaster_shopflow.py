#!/usr/bin/env python3
"""Run a bounded EvoMaster black-box campaign against ShopFlow via gateway."""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from datetime import datetime, timezone

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lab-apps/custom_1/cyber-range"))
import run_trace  # noqa: E402

GATEWAY = "http://127.0.0.1:8102"
LAB_KEY = "lab-only-synthetic-key"


def reset(run_id: str, phase: str):
    headers = {
        "x-runtrace-actor": "lab-control", "x-lab-run-id": run_id,
        "x-lab-sequence-id": f"B5-{phase}", "x-lab-valid-request": "true",
        "x-lab-operation-id": "lab_reset", "X-Lab-Key": LAB_KEY,
    }
    status, body = run_trace.http(GATEWAY, "POST", "/_lab/reset", headers=headers)
    if status != 200:
        raise SystemExit(f"ShopFlow reset {phase} failed through gateway: HTTP {status}")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--run-id", required=True)
    p.add_argument("--openapi", required=True, type=Path)
    p.add_argument("--out-dir", required=True, type=Path)
    p.add_argument("--jar", required=True, type=Path)
    p.add_argument("--duration", default="30s")
    p.add_argument("--rate-per-minute", type=int, default=300)
    a = p.parse_args()
    if a.rate_per_minute < 1 or a.rate_per_minute > 600:
        p.error("--rate-per-minute must be in [1, 600]")
    jar = a.jar if a.jar.is_absolute() else ROOT / a.jar
    spec = a.openapi if a.openapi.is_absolute() else ROOT / a.openapi
    out = a.out_dir if a.out_dir.is_absolute() else ROOT / a.out_dir
    if not jar.is_file() or not spec.is_file():
        p.error("EvoMaster JAR and OpenAPI file must exist")
    out.mkdir(parents=True, exist_ok=True)
    users = [
        ("actor-cathy", "cathy"), ("actor-carl", "carl"), ("actor-chris", "chris"),
        ("actor-sam", "sam"), ("actor-steve", "steve"),
        ("actor-olga", "olga"), ("actor-greta", "greta"),
    ]
    campaign_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    sequence_id = f"B5-{campaign_id}"
    token_rule = {
        "extractFrom": "body", "extractSelector": "/token", "sendIn": "header",
        "sendName": "Authorization", "sendTemplate": "Bearer {token}",
    }
    auth = []
    for actor, username in users:
        common_headers = [
            {"name": "x-runtrace-actor", "value": actor},
            {"name": "x-lab-valid-request", "value": "true"},
            {"name": "x-lab-sequence-id", "value": sequence_id},
        ]
        auth.append({
            "name": actor,
            "fixedHeaders": [dict(header) for header in common_headers],
            "loginEndpointAuth": {
                "payloadUserPwd": {
                    "username": username, "password": f"pw-{username}",
                    "usernameField": "username", "passwordField": "password",
                },
                "headers": [dict(header) for header in common_headers],
            },
        })
    config = {
        "configs": {
            "blackBox": "true", "problemType": "REST", "schema": str(spec),
            "base": GATEWAY, "maxTime": a.duration,
            "ratePerMinute": str(a.rate_per_minute),
            "outputFolder": str(out / "generated_tests"),
            "outputFormat": "PYTHON_UNITTEST",
        },
        "auth": auth,
        "authTemplate": {
            "loginEndpointAuth": {
                "endpoint": "/auth/login", "verb": "POST",
                "contentType": "application/json", "token": token_rule,
            },
        },
    }
    config_path = out / "evomaster.yaml"
    config_path.write_text(yaml.safe_dump(config, sort_keys=False), encoding="utf-8")
    reset(a.run_id, "before")
    command = ["java", "-jar", str(jar), "--configPath", str(config_path)]
    manifest = {
        "run_id": a.run_id, "app": "shopflow", "baseline": "B5",
        "tool": "EvoMaster", "target": GATEWAY, "duration": a.duration,
        "rate_per_minute": a.rate_per_minute, "auth_users": [actor for actor, _ in users],
        "campaign_id": campaign_id, "sequence_id": sequence_id,
        "started_at": datetime.now(timezone.utc).isoformat(),
        "note": "Black-box stateful campaign through the Safety Gateway; ground truth is not loaded.",
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    try:
        result = subprocess.run(command, cwd=out)
        return_code = result.returncode
    finally:
        reset(a.run_id, "after")
    manifest["finished_at"] = datetime.now(timezone.utc).isoformat()
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    (out / "exit_code.txt").write_text(f"{return_code}\n", encoding="utf-8")
    return return_code


if __name__ == "__main__":
    raise SystemExit(main())
