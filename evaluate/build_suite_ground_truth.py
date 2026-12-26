#!/usr/bin/env python3
"""Build scoring truth for the cases selected by a universal test suite.

Known cases use the app's catalog/ground truth. Unmatched cases may use the
suite's expected label, but are marked provisional and require review.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SOURCES = {
    "custom": {
        "catalog": "lab-apps/custom/app/cyber-range/flaw_catalog.yaml",
        "truth": "lab-apps/custom/app/cyber-range/ground_truth/ground_truth.yaml",
    },
    "crapi": {
        "catalog": "lab-apps/crAPI/docs/flaw_catalog.yaml",
        "truth": None,
    },
    "tenantdesk": {
        "catalog": "lab-apps/custom_1/docs/tenantdesk/flaw_catalog_tenantdesk.yaml",
        "truth": "lab-apps/custom_1/cyber-range/ground_truth/ground_truth.yaml",
    },
    "shopflow": {
        "catalog": "lab-apps/custom_1/docs/shopflow/flaw_catalog_shopflow.yaml",
        "truth": "lab-apps/custom_1/cyber-range/ground_truth/ground_truth.yaml",
    },
}


def load_document(path: Path) -> Any:
    text = path.read_text(encoding="utf-8")
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        try:
            import yaml
        except ImportError as exc:
            raise SystemExit(f"Cannot parse YAML {path}; install project dependency PyYAML") from exc
        return yaml.safe_load(text)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def normalize_app(value: str) -> str:
    aliases = {"custom_mock": "custom", "crAPI": "crapi"}
    app = aliases.get(value, value.lower())
    if app not in SOURCES:
        raise ValueError(f"unsupported app adapter: {value!r}")
    return app


def parse_enabled_flags(value: str | None) -> set[str] | None:
    if value is None:
        return None
    if value.strip().upper() in ("ALL", "*"):
        return {"ALL"}
    if value.strip().upper() in ("NONE", "", "[]"):
        return set()
    return {item for item in re.split(r"[,;\s]+", value.strip()) if item}


def suite_case_id(case: dict[str, Any]) -> str:
    provenance = case.get("provenance") or {}
    value = (
        case.get("case_id")
        or provenance.get("catalog_case_id")
        or provenance.get("catalog_id")
        or case.get("test_id")
    )
    if not value:
        raise ValueError("suite case requires case_id, provenance.catalog_case_id, or test_id")
    return str(value)


def suite_expected(case: dict[str, Any]) -> str | None:
    expected = case.get("expected") or {}
    value = expected.get("ground_truth", case.get("ground_truth"))
    if value is None:
        return None
    value = str(value).strip().upper()
    aliases = {"VULNERABLE": "positive", "POSITIVE": "positive", "SAFE": "negative", "NEGATIVE": "negative"}
    return aliases.get(value)


def build_truth(suite: dict[str, Any], enabled_flags: str | None = None) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    cases = suite.get("cases")
    if not isinstance(cases, list) or not cases:
        raise ValueError("test suite must contain a non-empty cases array")
    application = suite.get("application") or {}
    suite_app = normalize_app(str(application.get("adapter") or application.get("app_id") or ""))
    selected_flags = parse_enabled_flags(enabled_flags)
    suite_id = str(suite.get("suite_id") or suite.get("run_id") or "unnamed-suite")

    documents: dict[str, dict[str, Any]] = {}
    source_paths: dict[str, Path] = {}
    truth_by_key: dict[tuple[str, str], dict[str, Any]] = {}
    truth_by_flag: dict[tuple[str, str], dict[str, Any]] = {}
    catalog_by_key: dict[tuple[str, str], dict[str, Any]] = {}
    for app in SOURCES:
        catalog_path = ROOT / SOURCES[app]["catalog"]
        source_paths[f"{app}.catalog"] = catalog_path
        catalog = load_document(catalog_path)
        documents[f"{app}.catalog"] = catalog
        for flaw in catalog.get("flaws", []):
            for key in (flaw.get("case_id"), flaw.get("id")):
                if key:
                    catalog_by_key[(app, str(key))] = flaw
        truth_ref = SOURCES[app]["truth"]
        if truth_ref:
            truth_path = ROOT / truth_ref
            source_paths[f"{app}.ground_truth"] = truth_path
            if f"{truth_path}" not in documents:
                documents[f"{truth_path}"] = load_document(truth_path)
            for row in documents[f"{truth_path}"].get("cases", []):
                row_app = normalize_app(str(row.get("app") or app))
                if row_app in (app, "tenantdesk", "shopflow"):
                    truth_by_key[(row_app, str(row.get("case_id")))] = row
                    if row.get("flag"):
                        truth_by_flag[(row_app, str(row["flag"]))] = row

    output: list[dict[str, Any]] = []
    output_by_key: dict[tuple[str, str], dict[str, Any]] = {}
    for case in cases:
        if not isinstance(case, dict):
            raise ValueError("each suite case must be an object")
        app = normalize_app(str(case.get("app") or suite_app))
        input_case_id = suite_case_id(case)
        lookup_key = (app, input_case_id)
        canonical = truth_by_key.get(lookup_key) or truth_by_flag.get(lookup_key)
        catalog_case = catalog_by_key.get(lookup_key)
        case_id = str((canonical or {}).get("case_id") or (catalog_case or {}).get("case_id") or input_case_id)
        key = (app, case_id)
        if key not in output_by_key:
            expected_doc = case.get("expected") or {}
            suite_label = suite_expected(case)
            flag = (
                (canonical or {}).get("flag")
                or (catalog_case or {}).get("enabled_by")
                or (catalog_case or {}).get("id")
                or expected_doc.get("flag")
            )
            flag_state = str(expected_doc.get("flag_state") or "").upper()
            is_static = app == "crapi" or flag_state == "STATIC"
            is_benign = bool((canonical or {}).get("is_benign"))
            in_scope = (catalog_case or {}).get("in_scope", True) is not False

            if canonical is not None or catalog_case is not None:
                if is_benign or not in_scope:
                    label = "negative" if is_benign else None
                    expected_for_run = "SAFE" if is_benign else "UNKNOWN"
                else:
                    if selected_flags is not None:
                        active = is_static or not flag or "ALL" in selected_flags or flag in selected_flags
                    elif flag_state == "DISABLED":
                        active = False
                    else:
                        active = True
                    label = "positive" if active else "negative"
                    expected_for_run = "VULNERABLE" if active else "SAFE"
                source_kind = "canonical_catalog_ground_truth" if canonical is not None else "canonical_catalog"
                needs_review = bool((canonical or {}).get("verification_status") in (None, "pending-human-review"))
            else:
                label = suite_label
                expected_for_run = {"positive": "VULNERABLE", "negative": "SAFE"}.get(label, "UNKNOWN")
                source_kind = "test_suite_provisional"
                needs_review = True

            family = (canonical or {}).get("family") or (catalog_case or {}).get("family") or case.get("family")
            if family is None:
                raise ValueError(f"{app}::{case_id}: no family in canonical source or suite")
            oracle_doc = case.get("oracle") or {}
            oracle_type = (
                (canonical or {}).get("oracle_type")
                or (catalog_case or {}).get("oracle")
                or oracle_doc.get("type")
            )
            evidence = (
                (canonical or {}).get("evidence_required")
                or oracle_doc.get("evidence_required")
                or []
            )
            canonical_expected = {"positive": "VULNERABLE", "negative": "SAFE"}.get(label)
            conflict = bool(suite_label and canonical_expected and suite_label != canonical_expected)
            row = {
                "schema_version": "suite-ground-truth/1.0",
                "app": app,
                "case_id": case_id,
                "canonical_case_id": (canonical or {}).get("case_id"),
                "flaw_id": flag or case_id,
                "case_id_aliases": [],
                "family": family,
                "secondary_families": (canonical or {}).get("secondary_families")
                or case.get("secondary_families", []),
                "split": (canonical or {}).get("split") or "unspecified",
                "label": label,
                "expected_for_run": expected_for_run,
                "flag": flag,
                "flag_state": "STATIC" if is_static else "ENABLED" if expected_for_run == "VULNERABLE" else "DISABLED",
                "oracle": {
                    "type": oracle_type,
                    "evidence_required": evidence,
                    "vulnerable_if": (canonical or {}).get("vulnerable_if", {}),
                },
                "test": {
                    "method": (canonical or {}).get("method") or (case.get("target") or {}).get("method"),
                    "path": (canonical or {}).get("path") or (case.get("target") or {}).get("path"),
                    "actor": {
                        "test": (canonical or {}).get("attacker")
                        or (case.get("actor") or {}).get("test_actor"),
                        "reference": (canonical or {}).get("victim")
                        or (case.get("actor") or {}).get("reference_actor"),
                    },
                    "object_id": (canonical or {}).get("object_id")
                    or (case.get("target") or {}).get("object_id"),
                    "setup_steps": (canonical or {}).get("setup_steps") or case.get("setup", []),
                    "request": {
                        "headers": (canonical or {}).get("request_headers")
                        or (case.get("request") or {}).get("headers", {}),
                        "body": (canonical or {}).get("request_body")
                        or (case.get("request") or {}).get("body"),
                    },
                },
                "expected_safe": (canonical or {}).get("expected_safe")
                or (canonical or {}).get("expected_safe_status")
                or expected_doc.get("safe_behavior"),
                "suite_expected_label": expected_doc.get("ground_truth"),
                "ground_truth_source": source_kind,
                "ground_truth_ref": SOURCES[app]["truth"] or SOURCES[app]["catalog"],
                "requires_human_review": needs_review or conflict or label is None,
                "label_conflict": conflict,
                "suite_test_ids": [],
            }
            output_by_key[key] = row
            output.append(row)
        row = output_by_key[key]
        test_id = str(case.get("test_id") or case_id)
        if test_id not in row["suite_test_ids"]:
            row["suite_test_ids"].append(test_id)
        if input_case_id not in row["case_id_aliases"]:
            row["case_id_aliases"].append(input_case_id)

    for row in output:
        row["suite_test_ids"].sort()
        row["case_id_aliases"].sort()
    manifest = {
        "schema_version": "suite-ground-truth-manifest/1.0",
        "suite_id": suite_id,
        "app": suite_app,
        "suite_case_count": len(cases),
        "ground_truth_case_count": len(output),
        "duplicate_suite_cases_collapsed": len(cases) - len(output),
        "enabled_flaws": "ALL" if selected_flags is None else sorted(selected_flags),
        "flag_default": "ALL",
        "sources": {
            key: {"path": str(path.relative_to(ROOT)), "sha256": sha256(path)}
            for key, path in source_paths.items()
        },
    }
    return output, manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path, help="Output ground-truth JSONL")
    parser.add_argument("--enabled-flags", help="ALL by default; NONE or comma-separated flag IDs")
    args = parser.parse_args()
    suite_path = args.suite if args.suite.is_absolute() else ROOT / args.suite
    out_path = args.out if args.out.is_absolute() else ROOT / args.out
    suite = load_document(suite_path)
    rows, manifest = build_truth(suite, args.enabled_flags)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        "".join(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n" for row in rows),
        encoding="utf-8",
    )
    manifest_path = out_path.with_name("ground_truth_manifest.json")
    manifest["suite_sha256"] = sha256(suite_path)
    manifest["output"] = str(out_path.relative_to(ROOT)) if out_path.is_relative_to(ROOT) else str(out_path)
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"ground_truth": str(out_path), **manifest}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
