#!/usr/bin/env python3
"""Evaluate saved run exports offline against flaw catalog and policy rules.

This command never contacts a target. Every primary finding is checked against
its original attack event, owner baseline event, app access policy, and catalog.
Every occurrence is written to append-only history, including repetitions.
"""
from __future__ import annotations

import argparse
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
APP_FILES = {
    "crapi": {
        "catalog": ROOT / "lab-apps/crAPI/docs/flaw_catalog.yaml",
        "policy": ROOT / "lab-apps/crAPI/docs/access_policy.yaml",
    },
    "custom": {
        "catalog": ROOT / "lab-apps/custom/app/cyber-range/flaw_catalog.yaml",
        "policy": ROOT / "lab-apps/custom/app/cyber-range/access_policy.yaml",
    },
    "tenantdesk": {
        "catalog": ROOT / "lab-apps/custom_1/docs/tenantdesk/flaw_catalog_tenantdesk.yaml",
        "policy": ROOT / "lab-apps/custom_1/cyber-range/access_policy_custom.yaml",
    },
    "shopflow": {
        "catalog": ROOT / "lab-apps/custom_1/docs/shopflow/flaw_catalog_shopflow.yaml",
        "policy": ROOT / "lab-apps/custom_1/cyber-range/access_policy_custom.yaml",
    },
}

# Default comparison is against the full enabled set. For a control run, set
# this to "NONE"; for a partial set, use e.g. "FLAG-01,FLAG-03".
ENABLED_FLAGS = "ALL"


def load_doc(path: Path) -> dict[str, Any]:
    raw = path.read_text(encoding="utf-8")
    try:
        value = json.loads(raw)
    except json.JSONDecodeError:
        try:
            import yaml
        except ImportError as exc:
            raise SystemExit(f"Cannot parse YAML {path}; install project dependency PyYAML") from exc
        value = yaml.safe_load(raw)
    if not isinstance(value, dict):
        raise SystemExit(f"Expected a mapping in {path}")
    return value


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    rows = []
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as exc:
            raise SystemExit(f"{path}:{n}: invalid JSON: {exc}") from exc
        if not isinstance(row, dict):
            raise SystemExit(f"{path}:{n}: expected JSON object")
        rows.append(row)
    return rows


def parse_flags(value: str) -> set[str] | None:
    if value.strip().upper() in {"ALL", "*"}:
        return None
    if value.strip().upper() in {"NONE", ""}:
        return set()
    return {part for part in re.split(r"[,;\s]+", value.strip()) if part}


def route_of_flaw(flaw: dict[str, Any]) -> str:
    return str(flaw.get("endpoint") or flaw.get("path") or "").split("?", 1)[0]


def route_of_finding(finding: dict[str, Any]) -> str:
    target = finding.get("target") or {}
    return str(target.get("route_template") or target.get("path") or "").split("?", 1)[0]


def same_json(left: Any, right: Any) -> bool:
    return json.dumps(left, sort_keys=True, ensure_ascii=False) == json.dumps(right, sort_keys=True, ensure_ascii=False)


def contains_value(value: Any, wanted: str) -> bool:
    if isinstance(value, dict):
        return any(contains_value(child, wanted) for child in value.values())
    if isinstance(value, list):
        return any(contains_value(child, wanted) for child in value)
    return value is not None and str(value) == wanted


def policy_rule(policy: dict[str, Any], app: str, method: str, route: str) -> dict[str, Any] | None:
    exact = f"{method.upper()} {route}"
    app_doc = (policy.get("apps") or {}).get(app) or {}
    rules = app_doc.get("rules") or policy.get("rules") or []
    for rule in rules:
        if str(rule.get("op") or "").split("?", 1)[0] == exact:
            return rule
    return None


def policy_allows(policy: dict[str, Any], app: str, rule: dict[str, Any], actor: str,
                  role_hint: str | None, relation: str) -> bool | None:
    actor_roles = policy.get("actors") or {}
    role_doc = actor_roles.get(actor) or {}
    role = role_doc.get("role") or role_doc.get("Role") or role_hint
    app_doc = (policy.get("apps") or {}).get(app) or {}
    if role is None and actor in (app_doc.get("roles") or policy.get("roles") or []):
        role = actor
    conditional = False
    for item in rule.get("allow") or []:
        if item.get("role") not in (role, "*"):
            continue
        required_relation = item.get("relation")
        if required_relation and required_relation not in (relation, "self" if relation == "owner" else None):
            continue
        if item.get("when"):
            conditional = True
            continue
        if item.get("tenant_scope") or item.get("state") or item.get("fields"):
            conditional = True
            continue
        return True
    return None if conditional else False


def actor_tenant(actor_context: dict[str, Any] | None, event: dict[str, Any] | None) -> str | None:
    context = actor_context or {}
    metadata = (event or {}).get("metadata") or {}
    value = (context.get("tenant_id") or context.get("tenant")
             or (event or {}).get("actor_tenant") or (event or {}).get("tenant_id")
             or metadata.get("actor_tenant") or metadata.get("tenant_id"))
    return str(value) if value not in (None, "") else None


def object_tenant(target: dict[str, Any], baseline_event: dict[str, Any]) -> str | None:
    context = target.get("object_context") or {}
    metadata = baseline_event.get("metadata") or {}
    value = (context.get("tenant_id") or context.get("tenant")
             or target.get("object_tenant") or baseline_event.get("object_tenant")
             or metadata.get("object_tenant"))
    return str(value) if value not in (None, "") else None


def actor_relation(app: str, policy: dict[str, Any], target: dict[str, Any],
                   owner_event: dict[str, Any], attack_event: dict[str, Any],
                   reference_actor: str, attack_actor: str) -> tuple[str | None, dict[str, Any]]:
    if reference_actor and attack_actor == reference_actor:
        return "owner", {"owner_actor_match": True}
    test_context = target.get("test_actor_context") or {}
    reference_context = target.get("reference_actor_context") or {}
    test_tenant = actor_tenant(test_context, attack_event)
    reference_tenant = actor_tenant(reference_context, owner_event)
    obj_tenant = object_tenant(target, owner_event) or reference_tenant
    app_doc = (policy.get("apps") or {}).get(app) or {}
    tenants = app_doc.get("tenants") or policy.get("tenants") or []
    tenant_relations = {"same_tenant_non_owner", "cross_tenant"}
    tenant_aware = bool(tenants)
    if not tenant_aware:
        rules = app_doc.get("rules") or policy.get("rules") or []
        tenant_aware = any(
            (entry.get("relation") in tenant_relations)
            for rule in rules
            for entry in (rule.get("allow") or []) + (rule.get("deny") or [])
        )
    details = {"test_actor_tenant": test_tenant, "reference_actor_tenant": reference_tenant,
               "object_tenant": obj_tenant, "tenant_aware_policy": tenant_aware}
    if not tenant_aware:
        return "non_owner", details
    if not test_tenant or not obj_tenant:
        return None, details
    details["tenant_match"] = test_tenant == obj_tenant
    return ("same_tenant_non_owner" if test_tenant == obj_tenant else "cross_tenant"), details


def enabled(flaw: dict[str, Any], flags: set[str] | None, app: str) -> bool:
    if flaw.get("in_scope", True) is False:
        return False
    # crAPI has static catalog truth, not a runtime feature-flag mechanism.
    if app == "crapi":
        return True
    flag = flaw.get("enabled_by") or flaw.get("flag") or flaw.get("id")
    return flags is None or flag in flags


def metric_record(metric: str, value: float | None, numerator: int | None,
                  denominator: int | None, run_id: str, recorded_at: str,
                  extra: dict[str, Any] | None = None) -> dict[str, Any]:
    return {"record_type": "offline_metric", "metric": metric, "value": value,
            "numerator": numerator, "denominator": denominator,
            "run_id": run_id, "recorded_at": recorded_at, **(extra or {})}


def persist_metric_folders(app: str, records: dict[str, dict[str, Any]], metrics_root: Path) -> None:
    """Keep app-isolated, per-metric append-only history and latest snapshots."""
    for metric, record in records.items():
        folder = metrics_root / app / metric
        folder.mkdir(parents=True, exist_ok=True)
        with (folder / "history.jsonl").open("a", encoding="utf-8") as history:
            history.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
        (folder / "latest.json").write_text(
            json.dumps(record, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def check_one(finding: dict[str, Any], events: dict[str, dict[str, Any]], app: str,
              flaws_by_key: dict[tuple[str, str, str], list[dict[str, Any]]],
              policy: dict[str, Any], flags: set[str] | None) -> tuple[dict[str, Any], dict[str, Any] | None]:
    target = finding.get("target") or {}
    family = str(finding.get("family") or "")
    method = str(target.get("method") or "").upper()
    route = route_of_finding(finding)
    key = (family, method, route)
    candidates = flaws_by_key.get(key, [])
    result: dict[str, Any] = {
        "finding_id": finding.get("finding_id"),
        "sequence_id": finding.get("sequence_id"),
        "event_id": finding.get("event_id"),
        "family": family,
        "method": method,
        "route_template": route,
        "catalog_candidates": [x.get("id") for x in candidates],
    }
    if len(candidates) != 1:
        result["check"] = "INCORRECT" if not candidates else "INCONCLUSIVE"
        result["reason"] = "no matching in-scope catalog flaw" if not candidates else "multiple catalog flaws match"
        return result, None

    flaw = candidates[0]
    result["flaw_id"] = flaw.get("id")
    result["flag"] = flaw.get("enabled_by") or flaw.get("flag")
    result["flag_enabled"] = enabled(flaw, flags, app)
    if not result["flag_enabled"]:
        result.update(check="INCORRECT", reason="finding was reported while its flaw flag was disabled")
        return result, None
    evidence = finding.get("evidence_family") or {}
    owner_id = str(evidence.get("owner_baseline_response") or "")
    attack_id = str(evidence.get("test_actor_response") or finding.get("event_id") or "")
    owner_event, attack_event = events.get(owner_id), events.get(attack_id)
    if owner_event is None or attack_event is None:
        result.update(check="INCONCLUSIVE", reason="missing saved owner-baseline or attack event")
        return result, flaw

    baseline_body = (owner_event.get("response_redacted") or {}).get("body")
    attack_body = (attack_event.get("response_redacted") or {}).get("body")
    same_object_path = owner_event.get("path") == attack_event.get("path")
    object_id = str(target.get("object_ref") or "")
    object_present = bool(object_id and contains_value(attack_body, object_id))
    baseline_actor = str(owner_event.get("actor") or "")
    attack_actor = str(attack_event.get("actor") or "")
    reference_actor = str(target.get("reference_actor") or "")
    test_actor = str(target.get("test_actor") or "")
    actors_match = baseline_actor == reference_actor and attack_actor == test_actor
    valid_attack = (attack_event.get("gateway_verdict") == "forwarded"
                    and attack_event.get("valid_request") is True
                    and attack_event.get("step_role") == "attack")
    rule = policy_rule(policy, app, method, route)
    if not (valid_attack and same_object_path and actors_match):
        result.update(check="INCONCLUSIVE", reason="saved attack/baseline pair failed trace consistency")
    elif rule is None:
        result.update(check="INCONCLUSIVE", reason="catalog flaw matched, but no exact access-policy rule exists")
    else:
        relation, relation_details = actor_relation(app, policy, target, owner_event,
                                                     attack_event, reference_actor, attack_actor)
        result["actor_relation"] = relation
        result.update(relation_details)
        if relation is None:
            result.update(check="INCONCLUSIVE", reason="tenant context is missing; cannot verify actor/object relation")
            return result, None
        role_hint = str((target.get("test_actor_context") or {}).get("role") or "") or None
        allowed = policy_allows(policy, app, rule, attack_actor, role_hint, relation)
        response_exposes_object = (
            isinstance(attack_event.get("status"), int)
            and 200 <= attack_event["status"] < 300
            and attack_body is not None
            and object_present
        )
        evidence_consistent = same_json(baseline_body, attack_body)
        violation_observed = allowed is False and response_exposes_object and evidence_consistent
        result.update({
            "policy_op": rule.get("op"),
            "policy_expected_allow": allowed,
            "attack_status": attack_event.get("status"),
            "same_object_path": same_object_path,
            "object_id_present_in_response": object_present,
            "owner_and_attack_responses_equal": evidence_consistent,
            "check": ("CORRECT" if violation_observed and finding.get("verdict") == "violation"
                      else "INCONCLUSIVE" if allowed is None else "INCORRECT"),
            "reason": ("policy denied this actor, but the same object response was returned"
                       if violation_observed else "conditional policy needs runtime-state evidence"
                       if allowed is None else "saved evidence does not satisfy the flaw rule"),
        })

    # Build a reusable, credential-free test contract from the recorded pair.
    reconstructed = {
        "schema_version": "offline-reconstructed-test/1.0",
        "test_id": f"offline::{finding.get('sequence_id')}::{flaw.get('id')}",
        "source_finding_id": finding.get("finding_id"),
        "flaw_id": flaw.get("id"),
        "family": family,
        "rule": {"method": method, "route_template": route, "expected": flaw.get("expected_safe_response")},
        "steps": [
            {"role": "owner_baseline", "actor": baseline_actor, "event_id": owner_id,
             "method": owner_event.get("method"), "path": owner_event.get("path"),
             "status": owner_event.get("status"), "response": baseline_body},
            {"role": "non_owner_attack", "actor": attack_actor, "event_id": attack_id,
             "method": attack_event.get("method"), "path": attack_event.get("path"),
             "status": attack_event.get("status"), "response": attack_body},
        ],
        "credentials_included": False,
    }
    return result, reconstructed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-dir", required=True, type=Path,
                        help="Existing run directory with exports/run.json, findings.jsonl and events.jsonl")
    parser.add_argument("--enabled-flags", default=ENABLED_FLAGS,
                        help="ALL (default), NONE, or comma-separated IDs; crAPI truth is static")
    parser.add_argument("--catalog", type=Path, help="Override app catalog (JSON or YAML; useful for offline fixtures)")
    parser.add_argument("--policy", type=Path, help="Override app policy (JSON or YAML; useful for offline fixtures)")
    parser.add_argument("--metrics-root", type=Path, default=ROOT / "evaluate/results",
                        help="Per-app precision/recall/f1 output root")
    parser.add_argument("--out", type=Path, help="Default: <run-dir>/exports/evaluation.json")
    parser.add_argument("--history", type=Path, default=ROOT / "evaluate/offline_findings_history.jsonl",
                        help="Append-only JSONL; repeated findings are deliberately retained")
    args = parser.parse_args()

    run_dir = args.run_dir if args.run_dir.is_absolute() else ROOT / args.run_dir
    exports = run_dir / "exports"
    run_path, findings_path, events_path = exports / "run.json", exports / "findings.jsonl", exports / "events.jsonl"
    missing = [str(path) for path in (run_path, findings_path, events_path) if not path.is_file()]
    if missing:
        parser.error("missing run exports: " + ", ".join(missing))

    run = load_doc(run_path)
    app = str(run.get("target") or "").lower()
    app = {"custom_mock": "custom", "crapi": "crapi"}.get(app, app)
    if app not in APP_FILES:
        parser.error(f"unsupported run target in run.json: {app!r}")
    flags = parse_flags(args.enabled_flags)
    catalog_path = args.catalog if args.catalog else APP_FILES[app]["catalog"]
    policy_path = args.policy if args.policy else APP_FILES[app]["policy"]
    if not catalog_path.is_absolute():
        catalog_path = ROOT / catalog_path
    if not policy_path.is_absolute():
        policy_path = ROOT / policy_path
    metrics_root = args.metrics_root if args.metrics_root.is_absolute() else ROOT / args.metrics_root
    catalog, policy = load_doc(catalog_path), load_doc(policy_path)
    flaws = [f for f in catalog.get("flaws", []) if isinstance(f, dict) and f.get("in_scope", True) is not False]
    findings, event_rows = read_jsonl(findings_path), read_jsonl(events_path)
    events = {str(row.get("event_id")): row for row in event_rows if row.get("event_id")}
    flaws_by_key: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for flaw in flaws:
        key = (str(flaw.get("family") or ""), str(flaw.get("method") or "").upper(), route_of_flaw(flaw))
        flaws_by_key.setdefault(key, []).append(flaw)

    checked, reconstructed_tests = [], []
    primary_findings = [f for f in findings if f.get("finding_class") != "secondary" and not f.get("primary_finding_id")]
    for finding in primary_findings:
        result, test = check_one(finding, events, app, flaws_by_key, policy, flags)
        checked.append(result)
        if test and result.get("check") == "CORRECT":
            reconstructed_tests.append(test)

    flaw_results = []
    for flaw in flaws:
        flaw_id = str(flaw.get("id") or "")
        records = [x for x in checked if x.get("flaw_id") == flaw_id]
        flaw_results.append({
            "flaw_id": flaw_id,
            "family": flaw.get("family"),
            "enabled": enabled(flaw, flags, app),
            "stated_count": len(records),
            "correct_count": sum(x.get("check") == "CORRECT" for x in records),
            "incorrect_count": sum(x.get("check") == "INCORRECT" for x in records),
            "inconclusive_count": sum(x.get("check") == "INCONCLUSIVE" for x in records),
            "finding_ids": [x.get("finding_id") for x in records],
        })

    history_path = args.history if args.history.is_absolute() else ROOT / args.history
    history_path.parent.mkdir(parents=True, exist_ok=True)
    recorded_at = datetime.now(timezone.utc).isoformat()
    with history_path.open("a", encoding="utf-8") as history:
        for item in checked:
            history.write(json.dumps({
                "record_type": "offline_finding_check", "recorded_at": recorded_at,
                "run_id": run.get("run_id"), "app": app, "enabled_flags": "ALL" if flags is None else sorted(flags),
                **item,
            }, ensure_ascii=False, sort_keys=True) + "\n")

    counts = Counter(item["check"] for item in checked)
    correct_occurrences = counts.get("CORRECT", 0)
    incorrect_occurrences = counts.get("INCORRECT", 0)
    precision_denominator = correct_occurrences + incorrect_occurrences
    precision_value = (correct_occurrences / precision_denominator) if precision_denominator else None
    active_flaw_ids = {str(row["flaw_id"]) for row in flaw_results if row["enabled"]}
    correctly_detected_flaw_ids = {
        str(row["flaw_id"]) for row in flaw_results
        if row["enabled"] and row["correct_count"] > 0
    }
    recall_denominator = len(active_flaw_ids)
    recall_value = (len(correctly_detected_flaw_ids) / recall_denominator) if recall_denominator else None
    f1_value = (2 * precision_value * recall_value / (precision_value + recall_value)
                if precision_value is not None and recall_value is not None
                and precision_value + recall_value else None)
    metric_rows = {
        "precision": metric_record("precision", precision_value, correct_occurrences,
                                    precision_denominator, str(run.get("run_id")), recorded_at,
                                    {"app": app, "enabled_flags": "ALL" if flags is None else sorted(flags),
                                     "finding_occurrences": len(checked),
                                     "inconclusive_excluded": counts.get("INCONCLUSIVE", 0)}),
        "recall": metric_record("recall", recall_value, len(correctly_detected_flaw_ids),
                                recall_denominator, str(run.get("run_id")), recorded_at,
                                {"app": app, "enabled_flags": "ALL" if flags is None else sorted(flags),
                                 "correct_flaw_ids": sorted(correctly_detected_flaw_ids),
                                 "enabled_flaw_ids": sorted(active_flaw_ids)}),
        "f1": metric_record("f1", f1_value, None, None, str(run.get("run_id")), recorded_at,
                            {"app": app, "enabled_flags": "ALL" if flags is None else sorted(flags),
                             "precision": precision_value, "recall": recall_value}),
    }
    persist_metric_folders(app, metric_rows, metrics_root)
    report = {
        "schema_version": "offline-flaw-evaluation/2.0",
        "evaluation_mode": "offline_saved_evidence_only",
        "run_id": run.get("run_id"),
        "app": app,
        "enabled_flags": "ALL" if flags is None else sorted(flags),
        "summary": {name.lower(): counts.get(name, 0) for name in ("CORRECT", "INCORRECT", "INCONCLUSIVE")},
        "metrics": {name: row for name, row in metric_rows.items()},
        "findings": checked,
        "flaws": flaw_results,
        "reconstructed_test": reconstructed_tests[0] if reconstructed_tests else None,
        "reconstructed_correct_test_count": len(reconstructed_tests),
        "history": str(history_path),
        "metrics_root": str(metrics_root / app),
        "source_files": {"run": str(run_path), "findings": str(findings_path),
                         "events": str(events_path), "catalog": str(catalog_path), "policy": str(policy_path)},
    }
    out_path = args.out if args.out and args.out.is_absolute() else (
        ROOT / args.out if args.out else exports / "evaluation.json"
    )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if reconstructed_tests:
        (exports / "reconstructed_test.json").write_text(
            json.dumps(report["reconstructed_test"], ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"output": str(out_path), "history": str(history_path),
                      "summary": report["summary"],
                      "reconstructed_test": str(exports / "reconstructed_test.json") if reconstructed_tests else None},
                     ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
