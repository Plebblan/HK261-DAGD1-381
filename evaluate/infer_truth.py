#!/usr/bin/env python3
"""Infer white-box RSO and Flow truth into the root evaluate/ directory."""
from __future__ import annotations
import argparse, hashlib, json
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "lab-apps" / "custom_1" / "cyber-range"
OUT = ROOT / "evaluate" / "truth"

def load(path):
    text = path.read_text(encoding="utf-8")
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        try:
            import yaml
        except ImportError as exc:
            raise SystemExit(f"Cannot parse YAML {path}: install PyYAML") from exc
        return yaml.safe_load(text)

def rows(path):
    result=[]
    if not path:
        return result
    for n,line in enumerate(path.read_text(encoding="utf-8").splitlines(),1):
        if not line.strip(): continue
        try: result.append(json.loads(line))
        except json.JSONDecodeError as exc:
            raise SystemExit(f"{path}:{n}: invalid JSON: {exc}")
    return result

def dump_jsonl(path, items):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        for item in items:
            f.write(json.dumps(item, ensure_ascii=False, sort_keys=True) + "\n")

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--app", default="custom_1")
    ap.add_argument("--run-id", required=True)
    ap.add_argument("--sessions", type=Path, required=True)
    a=ap.parse_args()
    if a.app != "custom_1":
        ap.error("No white-box adapter installed for this app yet (supported: custom_1)")
    session_path=a.sessions if a.sessions.is_absolute() else ROOT/a.sessions
    if not session_path.is_file(): ap.error(f"sessions file not found: {session_path}")
    model_path=BASE/"model/rso_custom.yaml"
    object_path=BASE/"seed/objects_custom.json"
    flow_path=BASE/"workflows/workflows_custom.yaml"
    policy_path=BASE/"access_policy_custom.yaml"
    model, objects, workflows, policy = map(load,(model_path,object_path,flow_path,policy_path))
    sessions=rows(session_path)
    actors=model.get("actors",[])
    actor_by_id={x.get("ID"):x for x in actors}
    actor_by_session={x.get("SessionID"):x for x in actors if x.get("SessionID")}
    app_sessions=[]
    for s in sessions:
        app=(s.get("app") or s.get("target_id") or "").lower()
        actor=actor_by_id.get(s.get("actor_id")) or actor_by_session.get(s.get("session_id"))
        if actor and (not app or actor.get("App","").lower()==app):
            app_sessions.append({"app":actor.get("App"),"session_id":s.get("session_id"),"actor_id":actor.get("ID"),"role":actor.get("Role"),"tenant_id":actor.get("TenantID"),"active":bool(s.get("active",True)) and bool(actor.get("Active",True)),"session_source":"runtime_session+whitebox_actor_model"})
    obj_by_app={}
    for obj in objects.get("objects",[]):
        obj_by_app.setdefault(obj.get("App","").lower(),[]).append(obj)
    rso=[]
    for sess in app_sessions:
        if not sess["active"]: continue
        app=sess["app"].lower()
        for action in model.get("actions",[]):
            if action.get("App","").lower()!=app: continue
            roles=action.get("roles",[])
            role_allowed="*" in roles or sess["role"] in roles
            resource_type=action.get("resource_type","none")
            candidates=obj_by_app.get(app,[]) if resource_type not in ("none",None) else [None]
            for obj in candidates:
                if obj is not None and obj.get("ResourceType")!=resource_type: continue
                same_tenant=(obj is None or obj.get("TenantID") in (None,sess["tenant_id"]))
                owner=(obj is not None and obj.get("OwnerID")==sess["actor_id"])
                ownership=action.get("ownership","none")
                ownership_ok=(ownership in ("none",None) or owner or (ownership=="owner_or_agent_admin" and sess["role"] in ("Agent","Admin")) or (ownership=="owner_or_admin" and sess["role"]=="Admin"))
                allowed=bool(role_allowed and same_tenant and ownership_ok and sess["active"])
                rso.append({"app":app,"session_id":sess["session_id"],"actor_id":sess["actor_id"],"role":sess["role"],"tenant_id":sess["tenant_id"],"action_id":action.get("id"),"method":action.get("method"),"path":action.get("path"),"resource_type":resource_type,"object_id":obj.get("ID") if obj else None,"object_owner_id":obj.get("OwnerID") if obj else None,"object_tenant_id":obj.get("TenantID") if obj else None,"object_state":obj.get("State") if obj else None,"expected_authorized":allowed,"decision":"ALLOW" if allowed else "DENY","inference":"whitebox_model_intersection","provenance":{"model":"model/rso_custom.yaml","objects":"seed/objects_custom.json","session":"runtime session metadata"}})
    action_index={(x.get("App","").lower(),x.get("id")):x for x in model.get("actions",[])}
    flow=[]
    for wf in workflows.get("workflows",[]):
        app=wf.get("App","").lower()
        for idx,step in enumerate(wf.get("Steps",[])):
            raw=step.get("Action","")
            action_id=raw.split(":",1)[0]
            action=action_index.get((app,action_id),{})
            flow.append({"app":app,"flow_id":wf.get("ID"),"flow_name":wf.get("Name"),"step_index":idx,"step_id":f'{wf.get("ID")}:{idx+1}',"action_ref":raw,"action_id":action_id,"method":action.get("method"),"path":action.get("path"),"precondition":step.get("Precondition",{}),"postcondition":step.get("Postcondition",{}),"expected_roles":step.get("Precondition",{}).get("Role",action.get("roles",[])),"whitebox_truth":True,"provenance":{"workflow":"workflows/workflows_custom.yaml","action_model":"model/rso_custom.yaml"}})
    digest=hashlib.sha256(b"".join(p.read_bytes() for p in (model_path,object_path,flow_path,policy_path))).hexdigest()
    meta={"run_id":a.run_id,"app":a.app,"generated_at":datetime.now(timezone.utc).isoformat(),"model_bundle_sha256":digest,"session_count":len(app_sessions),"rso_truth_count":len(rso),"flow_truth_count":len(flow),"truth_kind":"whitebox_inferred"}
    out=OUT/a.run_id
    out.mkdir(parents=True,exist_ok=True)
    (out/"manifest.json").write_text(json.dumps(meta,indent=2)+"\n",encoding="utf-8")
    dump_jsonl(out/"rso_truth.jsonl",rso)
    dump_jsonl(out/"flow_truth.jsonl",flow)
    print(json.dumps({"truth_dir":str(out.relative_to(ROOT)),"rso_truth":len(rso),"flow_truth":len(flow),"sessions_resolved":len(app_sessions),"model_bundle_sha256":digest},indent=2))
if __name__=="__main__": main()
