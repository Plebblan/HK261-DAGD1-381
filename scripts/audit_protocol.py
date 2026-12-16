#!/usr/bin/env python3
"""Offline audit checks for a project run directory and optional metrics JSON.

This tool checks recorded artifacts. It does not send requests or certify a
target as secure. Checks that require authorization records, human review, or
ground-truth source files remain NOT_ASSESSED unless supplied separately.
"""
from __future__ import annotations

import argparse
import json
import math
import re
import sys
from pathlib import Path
from typing import Any


CHECKER_VERSION = "0.1.0"
GATEWAY_VERDICTS = {"forwarded", "blocked", "dry_run", "imported"}
SECRET_KEY = re.compile(r"password|passwd|secret|token|cookie|authorization|api[_-]?key", re.I)
BEARER_VALUE = re.compile(r"\bBearer\s+(?!token\b)[A-Za-z0-9._~+/=-]{12,}", re.I)


class AuditInputError(Exception):
    pass


def load_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise AuditInputError(f"cannot read JSON {path}: {exc}") from exc


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise AuditInputError(f"cannot read JSONL {path}: {exc}") from exc
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError as exc:
            raise AuditInputError(f"{path}:{number}: invalid JSON: {exc}") from exc
        if not isinstance(value, dict):
            raise AuditInputError(f"{path}:{number}: expected a JSON object")
        rows.append(value)
    return rows


def add_check(report: dict[str, Any], check_id: str, status: str,
              summary: str, **details: Any) -> None:
    report["checks"].append({"id": check_id, "status": status,
                             "summary": summary, "details": details})


def normalize_path(path: str) -> str:
    value = path.split("?", 1)[0]
    if not value.startswith("/"):
        value = "/" + value
    return value.rstrip("/") or "/"


def path_matches(template: str, concrete: str) -> bool:
    template = normalize_path(template)
    concrete = normalize_path(concrete)
    if template in {"*", "/**"}:
        return True
    parts = template.strip("/").split("/") if template != "/" else []
    actual = concrete.strip("/").split("/") if concrete != "/" else []
    if len(parts) != len(actual):
        return False
    return all((part.startswith("{") and part.endswith("}")) or part == value
               for part, value in zip(parts, actual))


def secret_values(value: Any, path: str = "$") -> list[str]:
    leaks: list[str] = []
    if isinstance(value, dict):
        for key, child in value.items():
            child_path = f"{path}.{key}"
            if SECRET_KEY.search(str(key)) and child not in (None, "", "[REDACTED]", "<redacted>", "REDACTED"):
                leaks.append(child_path)
            leaks.extend(secret_values(child, child_path))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            leaks.extend(secret_values(child, f"{path}[{index}]"))
    elif isinstance(value, str) and BEARER_VALUE.search(value):
        leaks.append(path)
    return leaks


def ratio(numerator: int | float, denominator: int | float) -> float | None:
    return round(numerator / denominator, 4) if denominator else None


def same_metric(actual: Any, expected: float | None) -> bool:
    if expected is None:
        return actual is None
    return isinstance(actual, (int, float)) and math.isclose(
        float(actual), expected, rel_tol=0.0, abs_tol=0.00011
    )


def audit_metrics(metrics_path: Path, report: dict[str, Any]) -> None:
    metrics = load_json(metrics_path)
    if not isinstance(metrics, dict):
        raise AuditInputError("metrics JSON must be an object")
    detection = metrics.get("case_detection")
    if not isinstance(detection, dict):
        add_check(report, "M-01", "FAIL", "metrics JSON has no case_detection object")
        return
    count_fields = ("tp", "fp", "fn", "tn")
    bad_counts = [key for key in count_fields
                  if not isinstance(detection.get(key), int) or detection[key] < 0]
    if bad_counts:
        add_check(report, "M-01", "FAIL", "confusion-matrix counts must be non-negative integers",
                  fields=bad_counts)
        return
    tp, fp, fn, tn = (detection[key] for key in count_fields)
    precision = ratio(tp, tp + fp)
    recall = ratio(tp, tp + fn)
    expected_f1 = ratio(2 * precision * recall, precision + recall) if precision is not None and recall is not None and precision + recall else None

    mismatches = []
    expected_fields = {
        "precision": precision,
        "recall_end_to_end": recall,
        "f1": expected_f1,
    }
    for key, expected in expected_fields.items():
        if not same_metric(detection.get(key), expected):
            mismatches.append({"field": f"case_detection.{key}",
                               "reported": detection.get(key), "recomputed": expected})

    by_app = metrics.get("by_app") or {}
    if isinstance(by_app, dict) and by_app:
        benign_fp = sum(v.get("fp", 0) for v in by_app.values() if isinstance(v, dict))
        benign_tn = sum(v.get("tn", 0) for v in by_app.values() if isinstance(v, dict))
        expected_fpr = ratio(benign_fp, benign_fp + benign_tn)
        if not same_metric(detection.get("false_positive_rate"), expected_fpr):
            mismatches.append({"field": "case_detection.false_positive_rate",
                               "reported": detection.get("false_positive_rate"),
                               "recomputed_from_by_app": expected_fpr})

    if mismatches:
        add_check(report, "M-01", "FAIL", "reported evaluation rates disagree with their published counts",
                  discrepancies=mismatches)
    else:
        add_check(report, "M-01", "PASS", "reported evaluation rates agree with published confusion-matrix counts",
                  tp=tp, fp=fp, fn=fn, tn=tn)

    scope = metrics.get("scope")
    if isinstance(scope, dict) and isinstance(scope.get("findings"), int) and isinstance(scope.get("ground_truth_cases"), int):
        add_check(report, "M-02", "PASS", "evaluation scope declares findings and ground-truth case counts",
                  findings=scope["findings"], ground_truth_cases=scope["ground_truth_cases"],
                  split=scope.get("split"))
    else:
        add_check(report, "M-02", "NOT_ASSESSED", "evaluation scope/denominators are incomplete")

    add_check(report, "M-03", "NOT_ASSESSED",
              "label custody, matching rules and joins require source ground truth and evaluator review",
              metrics_file=str(metrics_path))


def audit_run(run_dir: Path, expected_target: str | None,
              metrics_path: Path | None) -> dict[str, Any]:
    run_dir = run_dir.resolve()
    manifest_path = run_dir / "run.json"
    if not manifest_path.is_file():
        raise AuditInputError(f"run.json not found in {run_dir}")
    manifest = load_json(manifest_path)
    if not isinstance(manifest, dict):
        raise AuditInputError("run.json must contain an object")

    report: dict[str, Any] = {
        "checker": "audit_protocol.py",
        "checker_version": CHECKER_VERSION,
        "run_dir": str(run_dir),
        "run_id": manifest.get("run_id"),
        "target_id": manifest.get("target_id") or manifest.get("target"),
        "checks": [],
        "limits": [
            "This is an offline artifact audit, not a target security certification.",
            "Source authorization and actual ground-truth custody require human review.",
            "Metric arithmetic checks reported counts; it does not independently reconstruct labels or case joins.",
        ],
    }
    run_id = manifest.get("run_id")
    target_id = manifest.get("target_id") or manifest.get("target")
    if isinstance(run_id, str) and run_id and isinstance(target_id, str) and target_id:
        add_check(report, "R-01", "PASS", "run manifest identifies run and target",
                  run_id=run_id, target_id=target_id)
    else:
        add_check(report, "R-01", "FAIL", "run manifest lacks run_id or target_id")

    if expected_target and target_id != expected_target:
        add_check(report, "R-02", "FAIL", "run target does not match requested target",
                  expected=expected_target, observed=target_id)
    elif expected_target:
        add_check(report, "R-02", "PASS", "run target matches requested target", target_id=target_id)
    else:
        add_check(report, "R-02", "NOT_ASSESSED", "no expected target supplied; target identity not independently confirmed")

    artifacts = manifest.get("artifacts")
    artifact_paths: dict[str, Path] = {}
    artifact_failures = []
    if not isinstance(artifacts, dict):
        add_check(report, "R-03", "FAIL", "manifest has no artifacts object")
    else:
        for name, relative in artifacts.items():
            if not isinstance(relative, str):
                artifact_failures.append({"artifact": name, "reason": "path is not a string"})
                continue
            candidate = (run_dir / relative).resolve()
            if not candidate.is_relative_to(run_dir):
                artifact_failures.append({"artifact": name, "reason": "path escapes run directory"})
            elif not candidate.is_file():
                artifact_failures.append({"artifact": name, "reason": "file missing", "path": relative})
            else:
                artifact_paths[str(name)] = candidate
        if artifact_failures:
            add_check(report, "R-03", "FAIL", "one or more declared artifacts are missing or unsafe",
                      failures=artifact_failures)
        else:
            add_check(report, "R-03", "PASS", "all manifest artifacts exist within the run directory",
                      artifact_count=len(artifact_paths))

    trace_path = artifact_paths.get("trace")
    if trace_path is None:
        add_check(report, "T-01", "NOT_ASSESSED", "manifest does not provide a valid trace artifact")
        events: list[dict[str, Any]] = []
    else:
        events = load_jsonl(trace_path)
        add_check(report, "T-01", "PASS", "trace JSONL parses", event_count=len(events))

    seen_ids: set[str] = set()
    duplicate_ids: list[str] = []
    mismatch_run: list[int] = []
    mismatch_target: list[int] = []
    missing_fields: list[dict[str, Any]] = []
    invalid_gateways: list[dict[str, Any]] = []
    leak_paths: list[dict[str, Any]] = []
    for index, event in enumerate(events, 1):
        event_id = event.get("event_id")
        if isinstance(event_id, str):
            if event_id in seen_ids:
                duplicate_ids.append(event_id)
            seen_ids.add(event_id)
        if event.get("run_id") != run_id:
            mismatch_run.append(index)
        event_target = (event.get("metadata") or {}).get("target_id") or event.get("target_id")
        if not event_target:
            mismatch_target.append(index)
        elif target_id and event_target != target_id:
            mismatch_target.append(index)
        required = ("event_id", "run_id", "ts", "actor", "host", "method", "path", "gateway_verdict")
        absent = [key for key in required if event.get(key) in (None, "")]
        if absent:
            missing_fields.append({"line": index, "fields": absent})
        if event.get("gateway_verdict") not in GATEWAY_VERDICTS:
            invalid_gateways.append({"line": index, "value": event.get("gateway_verdict")})
        paths = secret_values(event.get("request_redacted"), "request_redacted")
        paths += secret_values(event.get("response_redacted"), "response_redacted")
        if paths:
            leak_paths.append({"line": index, "paths": paths})

    if duplicate_ids or mismatch_run or mismatch_target:
        add_check(report, "T-02", "FAIL", "trace identity consistency failed",
                  duplicate_event_ids=duplicate_ids, wrong_run_lines=mismatch_run,
                  wrong_target_lines=mismatch_target)
    else:
        add_check(report, "T-02", "PASS", "event IDs are unique and run/target identities agree",
                  event_count=len(events))
    if missing_fields or invalid_gateways:
        add_check(report, "T-03", "FAIL", "trace contains incomplete or invalid event records",
                  missing_fields=missing_fields, invalid_gateway_verdicts=invalid_gateways)
    else:
        add_check(report, "T-03", "PASS", "trace events contain required identity and gateway fields",
                  event_count=len(events))
    if leak_paths:
        add_check(report, "S-01", "FAIL", "sensitive-looking values are present in redacted request/response fields",
                  possible_leaks=leak_paths)
    else:
        add_check(report, "S-01", "PASS", "no unredacted values detected in sensitive-named fields",
                  events_checked=len(events))

    allowlist_path = artifact_paths.get("allowlist")
    if allowlist_path:
        allowlist = load_json(allowlist_path)
        manifest_hash = manifest.get("allowlist_hash")
        allowlist_hash = allowlist.get("allowlist_hash") if isinstance(allowlist, dict) else None
        if not manifest_hash or manifest_hash != allowlist_hash:
            add_check(report, "G-01", "FAIL", "manifest and generated allowlist hashes do not match",
                      manifest_hash=manifest_hash, allowlist_hash=allowlist_hash)
        else:
            add_check(report, "G-01", "PASS", "manifest and generated allowlist hashes agree",
                      allowlist_hash=manifest_hash)
        entries = allowlist.get("entries", []) if isinstance(allowlist, dict) else []
        if isinstance(allowlist, dict):
            entries = entries + [dict(item, allow=item.get("allow", True))
                                 for item in allowlist.get("extra_methods", [])
                                 if isinstance(item, dict)]
        forwarded_unmatched = []
        for index, event in enumerate(events, 1):
            if event.get("gateway_verdict") != "forwarded":
                continue
            method = str(event.get("method", "")).upper()
            event_path = str(event.get("path", ""))
            matches = [entry for entry in entries if isinstance(entry, dict)
                       and entry.get("allow") is True
                       and str(entry.get("method", "")).upper() in {method, "*"}
                       and path_matches(str(entry.get("path", "")), event_path)]
            if not matches:
                forwarded_unmatched.append({"line": index, "method": method, "path": event_path})
        if forwarded_unmatched:
            add_check(report, "G-02", "FAIL", "forwarded trace operations do not match an allowed generated entry",
                      events=forwarded_unmatched)
        else:
            add_check(report, "G-02", "PASS", "all forwarded trace operations match an allowed generated entry",
                      forwarded_count=sum(e.get("gateway_verdict") == "forwarded" for e in events))
        scope = allowlist.get("scope", {}) if isinstance(allowlist, dict) else {}
        hosts = scope.get("in_scope_hosts", []) if isinstance(scope, dict) else []
        out_of_scope_hosts = []
        for index, event in enumerate(events, 1):
            if event.get("gateway_verdict") != "forwarded":
                continue
            event_host = str(event.get("host", "")).lower()
            if not any(event_host == str(allowed).lower() for allowed in hosts):
                out_of_scope_hosts.append({"line": index, "host": event_host})
        if not hosts:
            add_check(report, "G-03", "NOT_ASSESSED", "allowlist has no explicit in-scope host list")
        elif out_of_scope_hosts:
            add_check(report, "G-03", "FAIL", "forwarded event host is absent from generated in-scope hosts",
                      events=out_of_scope_hosts, configured_hosts=hosts)
        else:
            add_check(report, "G-03", "PASS", "all forwarded event hosts match generated in-scope hosts",
                      configured_hosts=hosts)
    else:
        add_check(report, "G-01", "NOT_ASSESSED", "no generated allowlist artifact is available")
        add_check(report, "G-02", "NOT_ASSESSED", "forwarded operations cannot be compared with an allowlist")
        add_check(report, "G-03", "NOT_ASSESSED", "forwarded hosts cannot be compared with an allowlist")

    if metrics_path:
        audit_metrics(metrics_path.resolve(), report)
    else:
        add_check(report, "M-01", "NOT_ASSESSED", "no evaluation metrics JSON supplied")
        add_check(report, "M-02", "NOT_ASSESSED", "evaluation scope denominators not supplied")
        add_check(report, "M-03", "NOT_ASSESSED", "ground-truth custody and joins require evaluator artifacts/human review")

    add_check(report, "H-01", "NOT_ASSESSED", "written authorization, human adjudication and independent sign-off require review")
    statuses = [check["status"] for check in report["checks"]]
    report["summary"] = {
        "pass": statuses.count("PASS"),
        "fail": statuses.count("FAIL"),
        "not_assessed": statuses.count("NOT_ASSESSED"),
        "overall": "FAIL" if "FAIL" in statuses else "INCOMPLETE" if "NOT_ASSESSED" in statuses else "PASS",
    }
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_dir", type=Path, help="run directory containing run.json and declared artifacts")
    parser.add_argument("--target", help="expected target ID; mismatch fails the audit")
    parser.add_argument("--metrics", type=Path, help="optional evaluator metrics JSON for arithmetic/scope checks")
    parser.add_argument("--output", type=Path, help="write report JSON here; default prints to stdout")
    parser.add_argument("--fail-on-incomplete", action="store_true",
                        help="return exit code 1 when any check is NOT_ASSESSED")
    args = parser.parse_args()
    try:
        report = audit_run(args.run_dir, args.target, args.metrics)
    except AuditInputError as exc:
        print(json.dumps({"overall": "FAIL", "error": str(exc)}, indent=2), file=sys.stderr)
        return 2
    rendered = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
        print(json.dumps({"overall": report["summary"]["overall"], "report": str(args.output)}))
    else:
        sys.stdout.write(rendered)
    if report["summary"]["fail"]:
        return 1
    if args.fail_on_incomplete and report["summary"]["not_assessed"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
