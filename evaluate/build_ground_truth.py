#!/usr/bin/env python3
"""Compile per-run white-box ground truth from policy, business graph and flaw catalog.

Truth is evaluator-owned (evaluate/truth/<run_id>). The run's enabled flaw set is
mandatory input: it is read from run metadata/trace output or supplied explicitly.
An empty set is a valid patched/default run, not an unknown flag state.
"""
from __future__ import annotations
import argparse, hashlib, json, re, sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "lab-apps/custom_1/cyber-range"
OUT = ROOT / "evaluate/truth"

def load_doc(path: Path):
    raw = path.read_bytes()
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError):
        try:
            import yaml
        except ImportError as exc:
            raise SystemExit(f"Cannot parse YAML {path}; install project dependency PyYAML") from exc
        return yaml.safe_load(raw)

def read_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return load_doc(path)

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def norm_flags(value):
    if value is None:
        raise ValueError("enabled flaw set is missing (None is not equivalent to NONE)")
    if isinstance(value, str):
        if value.strip().upper() in ("NONE", "", "[]"):
            return []
        if value.strip().upper() == "ALL":
            return ["ALL"]
        values = re.split(r"[,;\s]+", value.strip())
    elif isinstance(value, (list, tuple, set)):
        values = list(value)
    else:
        raise ValueError(f"unsupported enabled_flaws value: {value!r}")
    flags = sorted({str(x).strip() for x in values if str(x).strip()})
    return ["ALL"] if "ALL" in flags else flags

def discover_flags(args, run_dir: Path | None):
    if args.enabled_flags is not None:
        return norm_flags(args.enabled_flags), "cli"
    candidates=[]
    if args.run_metadata:
        candidates.append(args.run_metadata if args.run_metadata.is_absolute() else ROOT/args.run_metadata)
    if run_dir and run_dir.exists():
        candidates += [run_dir/"run.json", run_dir/"manifest.json", run_dir/"trace_results.json"]
        candidates += sorted(run_dir.glob("*.json"))
        candidates += sorted(run_dir.glob("**/*.json"))
    for path in candidates:
        if not path.is_file():
            continue
        try: doc=read_json(path)
        except Exception: continue
        if isinstance(doc,dict):
            if "enabled_flaws" in doc and doc["enabled_flaws"] is not None:
                return norm_flags(doc["enabled_flaws"]), str(path)
            # run_trace emits a summary object with traces[]; every trace has enabled_flaws
            for key in ("traces","results","trace_results"):
                entries=doc.get(key)
                if isinstance(entries,list):
                    sets=[norm_flags(x["enabled_flaws"]) for x in entries
                          if isinstance(x,dict) and x.get("enabled_flaws") is not None]
                    if sets:
                        union=sorted({f for group in sets for f in group})
                        return (["ALL"] if "ALL" in union else union), str(path)
    raise SystemExit("Cannot establish this run's enabled flaw set. Pass --enabled-flags NONE (for default/patched apps), --enabled-flags TD-01,SF-02, or --run-metadata pointing to run/health output.")

def policy_rule(policy, app, policy_ref, method, path):
    app_doc=(policy.get("apps") or {}).get(app,{})
    rules=app_doc.get("rules",[])
    ref=(policy_ref or "").strip()
    method_path=f"{str(method or '').upper()} {path or ''}".strip()
    for rule in rules:
        op=str(rule.get("op","")).strip()
        if (ref and op==ref) or (op==method_path):
            return rule
    return None

def find_invariants(graph, app, flaw_id, invariant_id):
    app_doc=(graph.get("apps") or {}).get(app,{})
    found=[]
    for entity_name, entity in (app_doc.get("entities") or {}).items():
        for inv in entity.get("invariants",[]) or []:
            if (invariant_id and inv.get("id")==invariant_id) or (flaw_id and inv.get("flaw")==flaw_id):
                found.append({"entity":entity_name, **inv})
    return found

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--run-id",required=True)
    p.add_argument("--run-dir",type=Path)
    p.add_argument("--run-metadata",type=Path)
    p.add_argument("--enabled-flags",help="Actual runtime flags: NONE, ALL, or comma-separated IDs")
    p.add_argument("--app",action="append",help="Filter app(s), repeatable")
    a=p.parse_args()
    paths={
      "policy":BASE/"access_policy_custom.yaml",
      "business_state_graph":BASE/"business_state_graph_custom.yaml",
      "flaw_catalog":BASE/"flaw_catalog_custom.yaml",
      "ground_truth":BASE/"ground_truth/ground_truth.yaml",
    }
    missing=[str(x) for x in paths.values() if not x.is_file()]
    if missing: raise SystemExit("Missing white-box source(s): "+", ".join(missing))
    run_dir=(a.run_dir if a.run_dir and a.run_dir.is_absolute() else ROOT/a.run_dir) if a.run_dir else None
    flags, flag_source=discover_flags(a,run_dir)
    policy, graph, catalog, gt=(load_doc(paths[k]) for k in ("policy","business_state_graph","flaw_catalog","ground_truth"))
    catalog_by_case={(x.get("app"),x.get("case_id")):x for x in catalog.get("flaws",[])}
    rows=[]
    for case in gt.get("cases",[]):
        app=case.get("app")
        if a.app and app not in a.app: continue
        catalog_case=catalog_by_case.get((app,case.get("case_id")), {})
        flag=case.get("flag") or catalog_case.get("id")
        benign=bool(case.get("is_benign"))
        active=bool(flag and ("ALL" in flags or flag in flags))
        rule=policy_rule(policy,app,case.get("policy_ref") or catalog_case.get("policy_ref"),case.get("method"),case.get("path"))
        invs=find_invariants(graph,app,flag,case.get("invariant_id") or catalog_case.get("invariant_id"))
        policy_status="matched" if rule else "unmatched"
        if not benign and not rule:
            policy_status="missing_policy_rule"
        row={
          "schema_version":"whitebox-ground-truth/1.0",
          "case_key":f"{app}::{case.get('case_id')}",
          "case_id":case.get("case_id"),"app":app,"family":case.get("family"),
          "secondary_families":case.get("secondary_families",[]),
          "operation":{"operation_id":case.get("operation_id"),"method":case.get("method"),"path":case.get("path"),"policy_ref":case.get("policy_ref")},
          "scenario":case.get("scenario"),"actor":{"test":case.get("attacker"),"reference":case.get("victim"),"tenant_id":case.get("actor_tenant_id")},
          "object":{"id":case.get("object_id"),"tenant_id":case.get("object_tenant_id"),"origin":case.get("object_id_origin")},
          "classification_truth":{
            "label":"benign" if benign else "planted_positive",
            "planted_flag":flag,
            "flag_enabled":active if not benign else False,
            "expected_vulnerable_for_this_run":bool(not benign and active),
            "expected_secure_for_this_run":bool(benign or not active),
            "run_oracle_state":"BENIGN" if benign else ("ACTIVE_VULNERABILITY_EXPECTED" if active else "DISABLED_PATCHED_EXPECTED"),
            "verification_status":case.get("verification_status","pending-human-review")
          },
          "oracle":{
            "type":case.get("oracle_type"),"vulnerable_if":case.get("vulnerable_if",{}),
            "expected_safe_status":case.get("expected_safe_status",[]),
            "allowed_field_set":case.get("allowed_field_set"),
            "forbidden_field_set":case.get("forbidden_field_set"),
            "forbidden_row_filter":case.get("forbidden_row_filter"),
            "restricted_properties":case.get("restricted_properties"),
            "invariant_id":case.get("invariant_id"),
            "expected_safe":case.get("expected_safe"),
            "observed_when_enabled":case.get("observed_when_enabled"),
          },
          "policy_truth":{"match_status":policy_status,"rule":rule,"default":policy.get("default","deny")},
          "business_state_truth":{"invariants":invs,"invariant_match_status":"matched" if invs else ("not_applicable" if case.get("oracle_type")!="state_invariant" else "missing_invariant")},
          "test":{"trace_ref":case.get("trace_ref"),"setup_steps":case.get("setup_steps",[]),"request":{"method":case.get("method"),"path":case.get("path"),"headers":case.get("request_headers",{}),"body":case.get("request_body")}},
          "catalog":{"flag":flag,"severity":case.get("severity") or catalog_case.get("severity"),"code_ref":catalog_case.get("code_ref"),"mapping":catalog_case.get("mapping"),"in_scope":catalog_case.get("in_scope",True)},
          "provenance":{"sources":{k:{"path":str(v.relative_to(ROOT)),"sha256":sha(v)} for k,v in paths.items()},"enabled_flags_source":flag_source}
        }
        if not benign and (policy_status!="matched" or (case.get("oracle_type")=="state_invariant" and not invs)):
            row["classification_truth"]["requires_human_review"]=True
        rows.append(row)
    if not rows: raise SystemExit("No cases matched requested app filter")
    out=OUT/a.run_id
    out.mkdir(parents=True,exist_ok=True)
    target=out/"ground_truth.jsonl"
    with target.open("w",encoding="utf-8") as f:
        for row in rows: f.write(json.dumps(row,ensure_ascii=False,sort_keys=True)+"\n")
    manifest={
      "schema_version":"whitebox-ground-truth-manifest/1.0","run_id":a.run_id,
      "generated_at":datetime.now(timezone.utc).isoformat(),"truth_kind":"whitebox_policy_business_flaw_compilation",
      "enabled_flaws":flags,"enabled_flaws_source":flag_source,
      "case_count":len(rows),"planted_cases":sum(x["classification_truth"]["label"]=="planted_positive" for x in rows),
      "active_planted_cases":sum(x["classification_truth"]["expected_vulnerable_for_this_run"] for x in rows),
      "disabled_planted_cases":sum(x["classification_truth"]["label"]=="planted_positive" and not x["classification_truth"]["flag_enabled"] for x in rows),
      "benign_cases":sum(x["classification_truth"]["label"]=="benign" for x in rows),
      "policy_unmatched":sum(x["policy_truth"]["match_status"]!="matched" for x in rows if x["classification_truth"]["label"]=="planted_positive"),
      "state_invariant_unmatched":sum(x["business_state_truth"]["invariant_match_status"]=="missing_invariant" for x in rows),
      "sources":{k:{"path":str(v.relative_to(ROOT)),"sha256":sha(v)} for k,v in paths.items()},
      "output":str(target.relative_to(ROOT))
    }
    (out/"ground_truth_manifest.json").write_text(json.dumps(manifest,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    print(json.dumps(manifest,ensure_ascii=False,indent=2))
if __name__=="__main__": main()
