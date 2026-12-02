#!/usr/bin/env python3
"""Generate hypothetical evaluation cases from inferred truth; output belongs to runs/<run_id>/."""
from __future__ import annotations
import argparse, json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
TRUTH=ROOT/"evaluate"/"truth"

def read_jsonl(path):
    if not path.exists(): return []
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x.strip()]

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--run-id",required=True)
    p.add_argument("--run-dir",type=Path,required=True)
    p.add_argument("--app",choices=("custom","crapi","custom_1"))
    a=p.parse_args()
    truth=TRUTH/a.run_id
    rso=read_jsonl(truth/"rso_truth.jsonl")
    flows=read_jsonl(truth/"flow_truth.jsonl")
    if not (truth/"manifest.json").is_file():
        app_dirs=[]
        if a.app and (truth/a.app).is_dir(): app_dirs=[truth/a.app]
        elif truth.is_dir(): app_dirs=sorted(p for p in truth.iterdir() if p.is_dir())
        for app_dir in app_dirs:
            rso.extend(read_jsonl(app_dir/"rso_truth.jsonl"))
            flows.extend(read_jsonl(app_dir/"flow_truth.jsonl"))
    has_manifest=(truth/"manifest.json").is_file() or any((d/"manifest.json").is_file() for d in (truth.iterdir() if truth.is_dir() else []))
    if not has_manifest:
        p.error(f"white-box truth missing; run evaluate/infer_truth.py first: {truth}")
    cases=[]
    for n,row in enumerate(rso,1):
        cases.append({"case_id":f"RSO-{n:06d}","app":row["app"],"test_type":"authorization_boundary","actor_id":row.get("actor_id"),"session_id":row.get("session_id"),"action_id":row.get("action_id"),"object_id":row.get("object_id"),"expected_behavior":row.get("decision"),"expected_authorized":row.get("expected_authorized"),"source_truth":"rso_truth"})
    for n,row in enumerate(flows,1):
        cases.append({"case_id":f"FLOW-{n:06d}","app":row["app"],"test_type":"workflow_step","flow_id":row.get("flow_id"),"step_id":row.get("step_id") or row.get("transition_id"),"action_id":row.get("action_id") or row.get("action"),"method":row.get("method"),"path":row.get("path"),"precondition":row.get("precondition",{"from":row.get("from")}),"postcondition":row.get("postcondition",{"to":row.get("to")}),"expected_roles":row.get("expected_roles",row.get("actor")),"source_truth":"flow_truth"})
    suite={"schema_version":"universal-suite/1.0","run_id":a.run_id,"generator":"whitebox-gensuite-adapter/1.0","assumption_notice":"Hypothetical test cases generated from white-box inferred truth; not observed runtime outcomes.","case_count":len(cases),"cases":cases}
    out=a.run_dir if a.run_dir.is_absolute() else ROOT/a.run_dir
    out=out/"generated_suite"
    out.mkdir(parents=True,exist_ok=True)
    (out/"suite.json").write_text(json.dumps(suite,indent=2,ensure_ascii=False)+"\n",encoding="utf-8")
    (out/"manifest.json").write_text(json.dumps({"run_id":a.run_id,"case_count":len(cases),"rso_cases":len(rso),"flow_cases":len(flows),"truth_source":str(truth.relative_to(ROOT))},indent=2)+"\n",encoding="utf-8")
    print(json.dumps({"suite":str(out/"suite.json"),"cases":len(cases),"rso_cases":len(rso),"flow_cases":len(flows)},indent=2))
if __name__=="__main__": main()
