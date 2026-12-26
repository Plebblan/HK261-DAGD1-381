#!/usr/bin/env python3
"""Build matching ground truth, score a universal test suite, and record re-evaluations."""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from build_suite_ground_truth import build_truth, load_document, suite_case_id, normalize_app

ROOT = Path(__file__).resolve().parents[1]
METRIC_SCORER = ROOT / "lab-apps/custom_1/cyber-range/scripts/evaluate_metrics.py"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    rows = []
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as exc:
            raise SystemExit(f"{path}:{line_number}: invalid JSON: {exc}") from exc
        if not isinstance(row, dict):
            raise SystemExit(f"{path}:{line_number}: expected JSON object")
        rows.append(row)
    return rows


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.write_text(
        "".join(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n" for row in rows),
        encoding="utf-8",
    )


def suite_findings(
    suite: dict[str, Any], app: str, truth_rows: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    aliases = {}
    for row in truth_rows:
        for alias in [row["case_id"], *row.get("case_id_aliases", []), *row.get("suite_test_ids", [])]:
            aliases[(row["app"], str(alias))] = row["case_id"]
    rows = []
    for case in suite.get("cases", []):
        result = case.get("result") or {}
        finding = result.get("finding")
        if not isinstance(finding, bool):
            continue
        case_app = normalize_app(str(case.get("app") or app))
        input_case_id = suite_case_id(case)
        rows.append({
            "app": case_app,
            "case_id": aliases.get((case_app, input_case_id), input_case_id),
            "suite_case_id": input_case_id,
            "family": case.get("family"),
            "is_finding": finding,
            "evidence": result.get("evidence") or {},
        })
    return rows


def canonicalize_observations(
    rows: list[dict[str, Any]], truth_rows: list[dict[str, Any]], is_event: bool, default_app: str,
) -> list[dict[str, Any]]:
    aliases = {}
    for truth in truth_rows:
        for alias in [truth["case_id"], *truth.get("case_id_aliases", []), *truth.get("suite_test_ids", [])]:
            aliases[(truth["app"], str(alias))] = truth["case_id"]
    output = []
    for row in rows:
        metadata = row.get("metadata") or {}
        app = normalize_app(str(row.get("app") or metadata.get("target_id") or row.get("target_id") or default_app))
        raw_case_id = row.get("case_id") or row.get("matched_case_id")
        if not raw_case_id and is_event:
            headers = (row.get("request_redacted") or {}).get("headers") or {}
            raw_case_id = row.get("x-lab-case-id") or headers.get("x-lab-case-id") or headers.get("X-Lab-Case-Id")
        canonical_id = aliases.get((app, str(raw_case_id))) if raw_case_id else None
        if not row.get("app") or (canonical_id and canonical_id != raw_case_id):
            row = dict(row)
            row["app"] = app
        if canonical_id and canonical_id != raw_case_id:
            row["suite_case_id"] = raw_case_id
            row["case_id"] = canonical_id
        output.append(row)
    return output


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", required=True, type=Path)
    parser.add_argument("--run-id", required=True, help="Unique ID for this evaluation; use a new ID to reevaluate a flaw")
    parser.add_argument("--findings", type=Path, help="Optional detector findings JSONL; otherwise use result.finding in the suite")
    parser.add_argument("--events", action="append", type=Path, default=[], help="Forwarded execution events JSONL; repeatable")
    parser.add_argument("--enabled-flags", help="ALL by default; NONE or comma-separated flag IDs")
    parser.add_argument("--out-dir", type=Path, help="Default: evaluate/results/<run-id>/<app>")
    parser.add_argument("--history", type=Path, default=ROOT / "evaluate/reevaluation_history.jsonl")
    parser.add_argument("--summary", type=Path, default=ROOT / "evaluate/metrics_summary.json")
    args = parser.parse_args()

    suite_path = args.suite if args.suite.is_absolute() else ROOT / args.suite
    suite = load_document(suite_path)
    application = suite.get("application") or {}
    app = normalize_app(str(application.get("adapter") or application.get("app_id") or ""))
    out_dir = args.out_dir if args.out_dir and args.out_dir.is_absolute() else (
        ROOT / args.out_dir if args.out_dir else ROOT / "evaluate/results" / args.run_id / app
    )
    history_path = args.history if args.history.is_absolute() else ROOT / args.history
    summary_path = args.summary if args.summary.is_absolute() else ROOT / args.summary
    out_dir.mkdir(parents=True, exist_ok=True)
    metrics_path = out_dir / "metrics.json"
    if metrics_path.exists():
        parser.error(f"metrics already exist for this output directory; choose a new run-id or out-dir: {metrics_path}")

    history_rows = read_jsonl(history_path) if history_path.exists() else []
    if any(row.get("record_type") == "run_evaluation" and row.get("run_id") == args.run_id and row.get("app") == app for row in history_rows):
        parser.error(f"run-id {args.run_id!r} has already been recorded for {app}; choose a new run-id")

    truth_rows, truth_manifest = build_truth(suite, args.enabled_flags)
    gt_path = out_dir / "ground_truth.jsonl"
    write_jsonl(gt_path, truth_rows)
    truth_manifest["suite_sha256"] = sha256(suite_path)
    truth_manifest["output"] = str(gt_path)
    (out_dir / "ground_truth_manifest.json").write_text(
        json.dumps(truth_manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    if args.findings:
        findings_path = args.findings if args.findings.is_absolute() else ROOT / args.findings
        if not findings_path.is_file():
            parser.error(f"findings file not found: {findings_path}")
        findings = canonicalize_observations(read_jsonl(findings_path), truth_rows, False, app)
        findings_path = out_dir / "findings.normalized.jsonl"
        write_jsonl(findings_path, findings)
    else:
        findings = suite_findings(suite, app, truth_rows)
        if not findings:
            parser.error("provide --findings or completed suite cases with boolean result.finding values")
        findings_path = out_dir / "findings.from_suite.jsonl"
        write_jsonl(findings_path, findings)

    event_paths = []
    for path in args.events:
        resolved = path if path.is_absolute() else ROOT / path
        if not resolved.is_file():
            parser.error(f"events file not found: {resolved}")
        normalized_events = canonicalize_observations(read_jsonl(resolved), truth_rows, True, app)
        normalized_path = out_dir / f"events.normalized.{len(event_paths) + 1}.jsonl"
        write_jsonl(normalized_path, normalized_events)
        event_paths.append(normalized_path)

    command = [
        sys.executable, str(METRIC_SCORER),
        "--ground-truth", str(gt_path),
        "--findings", str(findings_path),
        "--app", app,
        "--split", "all",
        "--out", str(metrics_path),
    ]
    for event_path in event_paths:
        command.extend(["--events", str(event_path)])
    subprocess.run(command, cwd=ROOT, check=True)
    metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
    source_refs = {
        "suite": {"path": str(suite_path.relative_to(ROOT)) if suite_path.is_relative_to(ROOT) else str(suite_path), "sha256": sha256(suite_path)},
        "ground_truth": {
            "path": str(gt_path.relative_to(ROOT)) if gt_path.is_relative_to(ROOT) else str(gt_path),
            "sha256": sha256(gt_path),
        },
        "findings": {"path": str(findings_path.relative_to(ROOT)) if findings_path.is_relative_to(ROOT) else str(findings_path), "sha256": sha256(findings_path)},
    }
    recorded_at = datetime.now(timezone.utc).isoformat()
    common = {
        "run_id": args.run_id,
        "app": app,
        "recorded_at": recorded_at,
        "enabled_flaws": truth_manifest["enabled_flaws"],
        "sources": source_refs,
    }
    case_records = [
        {"record_type": "case_evaluation", **common, **case_result}
        for case_result in metrics.get("case_results", [])
    ]
    run_record = {
        "record_type": "run_evaluation",
        **common,
        "suite_case_count": len(suite.get("cases", [])),
        "scored_case_count": metrics["scope"]["ground_truth_cases"],
        "unknown_case_count": metrics["scope"]["unknown_ground_truth_cases"],
        "metrics": metrics["case_detection"],
        "probe_coverage": metrics["probe_coverage"],
    }
    history_path.parent.mkdir(parents=True, exist_ok=True)
    with history_path.open("a", encoding="utf-8") as history:
        for row in [*case_records, run_record]:
            history.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")

    aggregate_script = ROOT / "evaluate/aggregate_metrics.py"
    subprocess.run(
        [sys.executable, str(aggregate_script), "--history", str(history_path), "--out", str(summary_path)],
        cwd=ROOT,
        check=True,
    )
    print(json.dumps({
        "run_id": args.run_id,
        "app": app,
        "ground_truth_cases": len(truth_rows),
        "metrics": str(metrics_path),
        "history": str(history_path),
        "aggregate": str(summary_path),
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
