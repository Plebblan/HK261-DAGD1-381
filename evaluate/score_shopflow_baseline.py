#!/usr/bin/env python3
"""Offline-only mapping of ShopFlow baseline traffic to the hidden evaluation cases.

Run this after a baseline has finished. Ground truth is never passed to a
generator. Ambiguous request-to-case joins are reported, not guessed.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lab-apps/custom_1/cyber-range"))
import run_trace  # noqa: E402

GT_PATH = ROOT / "lab-apps/custom_1/cyber-range/ground_truth/ground_truth.yaml"


def read_jsonl(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def baseline_event(row, baseline):
    headers = (row.get("request_redacted") or {}).get("headers") or {}
    case_id = str(row.get("case_id") or "")
    user_agent = str(headers.get("user-agent", "")).lower()
    sequence = str(row.get("sequence_id") or "")
    if baseline in {"B2", "B3"}:
        return case_id.startswith(baseline + "-")
    if baseline == "B4":
        return sequence.startswith("B4-") or user_agent.startswith("schemathesis/")
    if baseline == "B5":
        return False
    return False


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--baseline", choices=("B2", "B3", "B4", "B5"), required=True)
    p.add_argument("--gateway-events", required=True, type=Path)
    p.add_argument("--out-dir", required=True, type=Path)
    p.add_argument("--enabled-flags", default="ALL",
                    help="Runtime flags: ALL by default, or comma-separated IDs confirmed from ShopFlow /_lab/health")
    a = p.parse_args()
    events_path = a.gateway_events if a.gateway_events.is_absolute() else ROOT / a.gateway_events
    out = a.out_dir if a.out_dir.is_absolute() else ROOT / a.out_dir
    out.mkdir(parents=True, exist_ok=True)
    gt = json.loads(GT_PATH.read_text(encoding="utf-8"))
    cases = [case for case in gt["cases"] if case.get("app") == "shopflow"]
    selected_events = [row for row in read_jsonl(events_path) if baseline_event(row, a.baseline)]
    if a.baseline == "B5":
        baseline_dir = out.parent
        manifest_path = baseline_dir / "manifest.json"
        if not manifest_path.is_file():
            p.error(f"B5 manifest is required to isolate one campaign: {manifest_path}")
        sequence_id = json.loads(manifest_path.read_text(encoding="utf-8")).get("sequence_id")
        if not sequence_id:
            p.error("B5 manifest is missing sequence_id; rerun B5 with the current runner")
        selected_events = [row for row in read_jsonl(events_path) if row.get("sequence_id") == sequence_id]
    enabled_flags = {value.strip() for value in a.enabled_flags.split(",") if value.strip()}
    mapped_events, findings, unmatched, ambiguous = [], [], [], []
    found_cases = set()
    map_counts = Counter()
    mapped_count = 0

    for event in selected_events:
        candidates = [
            case for case in cases
            if case.get("attacker") == event.get("actor")
            and str(case.get("method", "")).upper() == str(event.get("method", "")).upper()
            and case.get("path") == event.get("path")
        ]
        mapped = {
            "app": "shopflow", "case_id": None,
            "gateway_verdict": event.get("gateway_verdict"),
            "valid_request": bool(event.get("valid_request")),
            "method": event.get("method"), "path": event.get("path"),
            "actor": event.get("actor"), "status": event.get("status"),
            "event_id": event.get("event_id"),
        }
        if len(candidates) != 1:
            mapped_events.append(mapped)
            record = {"event_id": event.get("event_id"), "actor": event.get("actor"),
                      "method": event.get("method"), "path": event.get("path"),
                      "candidate_case_ids": [case.get("case_id") for case in candidates]}
            bucket = ambiguous if candidates else unmatched
            key = (record["actor"], record["method"], record["path"])
            bucket.append({"key": key, "event_id": record["event_id"], "candidate_case_ids": record["candidate_case_ids"]})
            continue

        case = candidates[0]
        case_id = case["case_id"]
        flag = case.get("flag")
        flag_enabled = not flag or "ALL" in enabled_flags or flag in enabled_flags
        mapped["case_id"] = case_id
        mapped["flag"] = flag
        mapped["flag_enabled"] = flag_enabled
        mapped_count += 1
        mapped_events.append(mapped)
        map_counts[case_id] += 1
        response = event.get("response_redacted")
        vulnerable = run_trace.vulnerable_if_matches(
            case.get("vulnerable_if") or {}, int(event.get("status") or 0), response,
        ) if not case.get("is_benign") and flag_enabled else False
        if vulnerable and case_id not in found_cases:
            found_cases.add(case_id)
            findings.append({
                "app": "shopflow", "case_id": case_id, "is_finding": True,
                "family": case.get("family"), "severity": case.get("severity"),
                "flag": flag, "flag_enabled": flag_enabled,
                "source": f"{a.baseline}-offline-ground-truth-oracle",
                "evidence": {
                    "request": (event.get("request_redacted") or {}).get("body"),
                    "response": response, "status": event.get("status"),
                    "raw_hash": event.get("response_hash"), "test_actor": event.get("actor"),
                },
            })

    for name, rows in (("events_mapped.jsonl", mapped_events), ("findings.jsonl", findings)):
        (out / name).write_text("".join(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n" for row in rows), encoding="utf-8")
    report = {
        "baseline": a.baseline, "app": "shopflow", "enabled_flags": sorted(enabled_flags),
        "ground_truth_loaded_after_execution": True,
        "selected_gateway_events": len(selected_events), "unambiguous_mappings": mapped_count,
        "mapped_ground_truth_cases": len(map_counts), "ground_truth_oracle_findings": len(findings),
        "ambiguous_joins": summarize_unmatched(ambiguous), "unmatched_requests": summarize_unmatched(unmatched),
        "case_request_counts": dict(map_counts),
        "warning": "Findings are produced by the shared offline ground-truth oracle, not the baseline tool's native alert output.",
    }
    (out / "offline_mapping.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


def summarize_unmatched(rows):
    counts = Counter()
    examples = {}
    for row in rows:
        key = row["key"]
        counts[key] += 1
        examples.setdefault(key, [])
        if len(examples[key]) < 3:
            examples[key].append(row["event_id"])
    groups = [
        {"actor": key[0], "method": key[1], "path": key[2], "count": count,
         "example_event_ids": examples[key]}
        for key, count in sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    ]
    return {
        "total_requests": len(rows),
        "distinct_actor_method_paths": len(groups),
        "top_20": groups[:20],
    }


if __name__ == "__main__":
    raise SystemExit(main())
