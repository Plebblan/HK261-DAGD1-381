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
    a=p.parse_args()
    truth=TRUTH/a.run_id
    rso=read_jsonl(truth/"rso_truth.jsonl")
    flows=read_jsonl(truth/"flow_truth.jsonl")
    if not (truth/"manifest.json").is_file():
        p.error(f"white-box truth missing; run evaluate/infer_truth.py first: {truth}")
    cases=[]
    for n,row in enumerate(rso,1):
        cases.append({"case_id":f"RSO-{n:06d}","app":row["app"],"test_type":"authorization_boundary","actor_id":row["actor_id"],"session_id":row["session_id"],"action_id":row["action_id"],"object_id":row.get("object_id"),"expected_behavior":row["decision"],"expected_authorized":row["expected_authorized"],"source_truth":"rso_truth"})
    for n,row in enumerate(flows,1):
        cases.append({"case_id":f"FLOW-{n:06d}","app":row["app"],"test_type":"workflow_step","flow_id":row["flow_id"],"step_id":row["step_id"],"action_id":row["action_id"],"method":row.get("method"),"path":row.get("path"),"precondition":row["precondition"],"postcondition":row["postcondition"],"expected_roles":row["expected_roles"],"source_truth":"flow_truth"})
    suite={"schema_version":"universal-suite/1.0","run_id":a.run_id,"generator":"whitebox-gensuite-adapter/1.0","assumption_notice":"Hypothetical test cases generated from white-box inferred truth; not observed runtime outcomes.","case_count":len(cases),"cases":cases}
    out=a.run_dir if a.run_dir.is_absolute() else ROOT/a.run_dir
    out=out/"generated_suite"
    out.mkdir(parents=True,exist_ok=True)
    (out/"suite.json").write_text(json.dumps(suite,indent=2,ensure_ascii=False)+"\n",encoding="utf-8")
    (out/"manifest.json").write_text(json.dumps({"run_id":a.run_id,"case_count":len(cases),"rso_cases":len(rso),"flow_cases":len(flows),"truth_source":str(truth.relative_to(ROOT))},indent=2)+"\n",encoding="utf-8")
    print(json.dumps({"suite":str((out/"suite.json").relative_to(ROOT)),"cases":len(cases),"rso_cases":len(rso),"flow_cases":len(flows)},indent=2))
if __name__=="__main__": main()
