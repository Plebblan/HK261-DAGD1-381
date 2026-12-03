#!/usr/bin/env python3
"""Normalize ground_truth.yaml into evaluator-only JSONL."""
from __future__ import annotations
import argparse, hashlib, json, sys
from pathlib import Path

VERSION="normalized-eval-case/1.0"
FAMILIES={"F1","F2","F3","F4","F5"}
SPLITS={"development","held-out"}

def load_doc(path):
    raw=path.read_bytes()
    try: return json.loads(raw)
    except json.JSONDecodeError:
        try: import yaml
        except ImportError as exc: raise SystemExit("Non-JSON YAML requires PyYAML") from exc
        return yaml.safe_load(raw)

def normalize(c,digest,source):
    required=("case_id","app","family","scenario","operation_id","method","path","oracle_type","expected_safe_status","is_benign","split")
    missing=[x for x in required if x not in c]
    if missing: raise ValueError(f"{c.get('case_id','<unknown>')}: missing {missing}")
    if c["family"] not in FAMILIES: raise ValueError(f"{c['case_id']}: invalid family")
    if not isinstance(c["is_benign"],bool): raise ValueError(f"{c['case_id']}: is_benign must be bool")
    if c["split"] not in SPLITS: raise ValueError(f"{c['case_id']}: invalid split {c['split']}")
    statuses=c["expected_safe_status"]
    if not isinstance(statuses,list) or not statuses: raise ValueError(f"{c['case_id']}: expected_safe_status must be non-empty list")
    try: statuses=sorted({int(x) for x in statuses})
    except (ValueError,TypeError) as exc: raise ValueError(f"{c['case_id']}: invalid statuses") from exc
    if any(x<100 or x>599 for x in statuses): raise ValueError(f"{c['case_id']}: status outside 100..599")
    benign=c["is_benign"]
    context_keys=("attacker","victim","object_id","actor_tenant_id","object_tenant_id","object_id_origin","role_matrix_cell","attempted_edge","violated_invariant")
    oracle_keys=("evidence_required","vulnerable_if","allowed_field_set","forbidden_field_set","forbidden_row_filter","restricted_properties","invariant_id","transition_ref","baseline_oracle_type","list_invariant_all_rows")
    oracle={"type":c.get("baseline_oracle_type") or c["oracle_type"],"expected_safe_status":statuses,
            "expected_safe_description":c.get("expected_safe"),"observed_when_enabled":c.get("observed_when_enabled")}
    oracle.update({k:c.get(k) for k in oracle_keys})
    return {"schema_version":VERSION,"case_key":f"{c['app']}::{c['case_id']}","case_id":str(c["case_id"]),
      "app":str(c["app"]),"label":"negative" if benign else "positive","family":c["family"],
      "secondary_families":sorted(set(c.get("secondary_families") or [])),"subtype":c.get("subtype"),
      "split":c["split"],"severity":c.get("severity"),"scenario":c["scenario"],
      "operation":{"operation_id":c["operation_id"],"method":str(c["method"]).upper(),"path":c["path"],"policy_ref":c.get("policy_ref")},
      "context":{k:c.get(k) for k in context_keys},
      "test":{"trace_ref":c.get("trace_ref"),"setup_steps":c.get("setup_steps") or [],
        "request":{"method":str(c["method"]).upper(),"path":c["path"],"headers":c.get("request_headers") or {},"body":c.get("request_body")}},
      "oracle":oracle,"taxonomy":{"cwe":c.get("cwe"),"owasp_api_2023":c.get("owasp_api_2023")},
      "ground_truth_private":{"is_benign":benign,"is_vulnerable":not benign,"planted_flag":c.get("flag") or None,
        "verification_status":c.get("verification_status"),"verified_by":c.get("verified_by"),"verified_at":c.get("verified_at")},
      "provenance":{"source_path":source,"source_sha256":digest}}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--input",required=True,type=Path); p.add_argument("--output",required=True,type=Path)
    p.add_argument("--split",choices=("all","development","held-out","heldout"),default="all")
    p.add_argument("--app",action="append")
    a=p.parse_args(); raw=a.input.read_bytes(); doc=load_doc(a.input)
    if not isinstance(doc,dict) or not isinstance(doc.get("cases"),list): p.error("input must contain cases[]")
    split="held-out" if a.split=="heldout" else a.split
    digest=hashlib.sha256(raw).hexdigest(); seen=set(); rows=[]
    for c in doc["cases"]:
        if not isinstance(c,dict): raise SystemExit("each cases[] item must be an object")
        key=(str(c.get("app")),str(c.get("case_id")))
        if key in seen: raise SystemExit(f"duplicate (app,case_id): {key}")
        seen.add(key)
        if a.app and c.get("app") not in a.app: continue
        if split!="all" and c.get("split")!=split: continue
        rows.append(normalize(c,digest,str(a.input)))
    if not rows: raise SystemExit("no cases matched filters")
    a.output.parent.mkdir(parents=True,exist_ok=True)
    with a.output.open("w",encoding="utf-8") as f:
        for row in rows: f.write(json.dumps(row,ensure_ascii=False,separators=(",",":"))+"\n")
    summary={"schema_version":VERSION,"cases":len(rows),"positive_planted":sum(x["label"]=="positive" for x in rows),
      "negative_benign":sum(x["label"]=="negative" for x in rows),"apps":sorted({x["app"] for x in rows}),
      "splits":sorted({x["split"] for x in rows}),"by_family":{k:sum(x["family"]==k for x in rows) for k in sorted(FAMILIES)},
      "source_sha256":digest,"output":str(a.output)}
    a.output.with_suffix(a.output.suffix+".manifest.json").write_text(json.dumps(summary,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    print(json.dumps(summary,ensure_ascii=False,indent=2)); return 0

if __name__=="__main__": sys.exit(main())
