#!/usr/bin/env python3
"""Aggregate catalog counts and the latest per-flaw outcomes from evaluation history."""
from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
CATALOGS = {
    "custom": "lab-apps/custom/app/cyber-range/flaw_catalog.yaml",
    "crapi": "lab-apps/crAPI/docs/flaw_catalog.yaml",
    "tenantdesk": "lab-apps/custom_1/docs/tenantdesk/flaw_catalog_tenantdesk.yaml",
    "shopflow": "lab-apps/custom_1/docs/shopflow/flaw_catalog_shopflow.yaml",
}


def load_document(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        try:
            import yaml
        except ImportError as exc:
            raise SystemExit(f"Cannot parse YAML {path}; install project dependency PyYAML") from exc
        return yaml.safe_load(text)


def read_history(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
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


def ratio(numerator: int, denominator: int) -> float | None:
    return round(numerator / denominator, 4) if denominator else None


def catalog_counts() -> dict[str, Any]:
    by_app = {}
    family_totals: Counter[str] = Counter()
    for app, relative_path in CATALOGS.items():
        doc = load_document(ROOT / relative_path)
        flaws = [flaw for flaw in doc.get("flaws", []) if flaw.get("in_scope", True)]
        counts = Counter(str(flaw.get("family") or "UNCLASSIFIED") for flaw in flaws)
        by_app[app] = {
            "total": len(flaws),
            "by_family": dict(sorted(counts.items())),
            "catalog_ref": relative_path,
        }
        family_totals.update(counts)
    return {
        "by_app": by_app,
        "by_family": dict(sorted(family_totals.items())),
        "total": sum(row["total"] for row in by_app.values()),
    }


def aggregate(history: list[dict[str, Any]]) -> dict[str, Any]:
    case_history: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    run_records = []
    legacy = []
    for row in history:
        if row.get("record_type") == "case_evaluation":
            flaw_id = row.get("flaw_id") or row.get("flag") or row.get("case_id")
            case_history[(str(row.get("app")), str(flaw_id))].append(row)
        elif row.get("record_type") == "run_evaluation":
            run_records.append(row)
        elif row.get("record_type") == "superseded_truth_snapshot":
            legacy.append(row)

    latest = [rows[-1] for rows in case_history.values()]
    counts = Counter(str(row.get("outcome") or "UNSCORED") for row in latest)
    tp, fp, fn, tn = (counts[name] for name in ("TP", "FP", "FN", "TN"))
    precision = ratio(tp, tp + fp)
    recall = ratio(tp, tp + fn)
    fpr = ratio(fp, fp + tn)

    per_app: dict[str, Counter[str]] = defaultdict(Counter)
    per_family: dict[str, Counter[str]] = defaultdict(Counter)
    latest_by_app = Counter()
    provisional = 0
    for row in latest:
        outcome = str(row.get("outcome") or "UNSCORED")
        app = str(row.get("app"))
        family = str(row.get("family") or "UNCLASSIFIED")
        latest_by_app[app] += 1
        per_app[app][outcome] += 1
        per_family[family][outcome] += 1
        provisional += row.get("ground_truth_source") == "test_suite_provisional"

    repeated = []
    for (app, case_id), rows in sorted(case_history.items()):
        distinct_runs = list(dict.fromkeys(str(row.get("run_id")) for row in rows))
        if len(distinct_runs) > 1:
            repeated.append({
                "app": app,
                "flaw_id": case_id,
                "case_ids": list(dict.fromkeys(str(row.get("case_id")) for row in rows)),
                "evaluation_count": len(rows),
                "run_ids": distinct_runs,
                "latest_run_id": distinct_runs[-1],
            })

    latest_runs = {}
    for row in run_records:
        latest_runs[str(row.get("app"))] = row
    return {
        "schema_version": "evaluation-metrics-summary/1.0",
        "aggregation_policy": "latest_record_per_app_case; repeated evaluations do not increase flaw denominators",
        "catalog_flaw_counts": catalog_counts(),
        "evaluation_history": {
            "run_count": len(run_records),
            "case_evaluation_records": sum(len(rows) for rows in case_history.values()),
            "distinct_evaluated_cases": len(case_history),
            "repeated_flaw_count": len(repeated),
            "repeated_flaws": repeated,
            "provisional_latest_case_count": provisional,
            "superseded_truth_snapshots_not_scored": legacy,
            "latest_run_by_app": {
                app: {
                    "run_id": row.get("run_id"),
                    "recorded_at": row.get("recorded_at"),
                    "metrics": row.get("metrics"),
                }
                for app, row in sorted(latest_runs.items())
            },
        },
        "latest_case_outcomes": {
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "tn": tn,
            "unprobed_negative": counts["UNPROBED_NEGATIVE"],
            "unscored": counts["UNSCORED"],
            "precision": precision,
            "recall": recall,
            "f1": ratio(2 * tp, 2 * tp + fp + fn),
            "false_positive_rate": fpr,
            "evaluated_cases_by_app": dict(sorted(latest_by_app.items())),
            "by_app": {app: dict(sorted(values.items())) for app, values in sorted(per_app.items())},
            "by_family": {family: dict(sorted(values.items())) for family, values in sorted(per_family.items())},
            "metrics_available": bool(run_records),
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--history", type=Path, default=ROOT / "evaluate/reevaluation_history.jsonl")
    parser.add_argument("--out", type=Path, default=ROOT / "evaluate/metrics_summary.json")
    args = parser.parse_args()
    history_path = args.history if args.history.is_absolute() else ROOT / args.history
    out_path = args.out if args.out.is_absolute() else ROOT / args.out
    summary = aggregate(read_history(history_path))
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
