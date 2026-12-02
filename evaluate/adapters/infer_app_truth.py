#!/usr/bin/env python3
"""App adapters for white-box RSO/Flow inference (custom and crAPI)."""
from __future__ import annotations
import argparse, hashlib, json, re
from datetime import datetime, timezone
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
APPS={
 "custom":{
  "app_id":"custom_mock",
  "base":ROOT/"lab-apps/custom/app/cyber-range",
  "policy":"access_policy.yaml","graph":"business_state_graph.yaml",
  "catalog":"flaw_catalog.yaml","model":"model/rso.yaml",
  "objects":"seed/objects.json","workflows":"workflows/workflows.yaml",
  "ground_truth":"ground_truth/ground_truth.yaml"
 },
 "crapi":{
  "app_id":"crapi",
  "base":ROOT/"lab-apps/crAPI/docs",
  "policy":"access_policy.yaml","graph":"business_state_graph.yaml",
  "catalog":"flaw_catalog.yaml","model":None,
  "objects":ROOT/"lab-apps/crAPI/cyber-range/seeds/crapi_seed.json",
  "workflows":None,"ground_truth":None
 },
}

def load(path):
 raw=path.read_bytes()
 try:return json.loads(raw)
 except Exception:
  import yaml
  return yaml.safe_load(raw)

def jlines(path):
 if not path or not path.exists(): return []
 return [json.loads(s) for s in path.read_text().splitlines() if s.strip()]

def dump(path, rows):
 path.parent.mkdir(parents=True,exist_ok=True)
 with path.open("w",encoding="utf-8") as f:
  for x in rows:f.write(json.dumps(x,ensure_ascii=False,sort_keys=True)+"\n")

def flags_from(args, run_dir):
 if args.enabled_flags is not None:
  raw=args.enabled_flags
  return ([] if raw.upper() in ("NONE","") else ["ALL"] if raw.upper()=="ALL" else sorted(set(re.split(r"[,;\s]+",raw)))), "cli"
 paths=[]
 if args.run_metadata: paths.append(args.run_metadata if args.run_metadata.is_absolute() else ROOT/args.run_metadata)
 if run_dir:
  paths += [run_dir/"run.json",run_dir/"manifest.json",run_dir/"trace_results.json"]
  paths += list(run_dir.glob("*.json"))
 for p in paths:
  if not p.is_file():continue
  try:d=load(p)
  except Exception:continue
  if isinstance(d,dict) and d.get("enabled_flaws") is not None:
   v=d["enabled_flaws"]
   if isinstance(v,str):v=[] if v.upper()=="NONE" else re.split(r"[,;\s]+",v)
   return sorted(set(map(str,v))),str(p)
  if isinstance(d,dict):
   for k in ("traces","results"):
    if isinstance(d.get(k),list):
     vals=[x.get("enabled_flaws") for x in d[k] if isinstance(x,dict) and x.get("enabled_flaws") is not None]
     if vals:
      merged=set()
      for v in vals:
       merged.update([] if v=="NONE" else (re.split(r"[,;\s]+",v) if isinstance(v,str) else v))
      return sorted(merged),str(p)
 raise SystemExit("Runtime flaw flags are unknown. Pass --enabled-flags NONE/ALL/ID1,ID2 or --run-metadata.")

def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def actor_rows(app, model, policy):
 if model and isinstance(model.get("actors"),list):
  return [{"actor_id":a.get("ID"),"role":a.get("Role"),"tenant_id":a.get("TenantID"),"session_id":a.get("SessionID"),"scopes":a.get("Scopes",[]),"active":a.get("Active",True)} for a in model["actors"]]
 out=[]
 for actor,meta in (policy.get("actors") or {}).items():
  out.append({"actor_id":actor,"role":meta.get("role"),"tenant_id":meta.get("tenant_id"),"session_id":None,"scopes":[],"active":True})
 return out

def relation_for(actor,obj):
 if not obj:return "not_applicable"
 if actor.get("actor_id")==obj.get("OwnerID") or actor.get("actor_id")==obj.get("owner_id"):return "owner"
 at=actor.get("tenant_id"); ot=obj.get("TenantID") or obj.get("tenant_id")
 if at and ot:return "same_tenant_non_owner" if at==ot else "cross_tenant"
 return "unknown"

def build_rso(app, actors, objects, model, policy):
 rows=[]
 rules=policy.get("rules",[])
 actions=(model or {}).get("actions",[])
 if actions:
  for actor in actors:
   for action in actions:
    if actor["role"] not in action.get("roles",[]) and "*" not in action.get("roles",[]):continue
    candidates=[o for o in objects if action.get("resource_type") in ("any",o.get("ResourceType"),o.get("resource_type"))]
    if action.get("resource_type") in (None,"none"):candidates=[None]
    for obj in candidates:
     rel=relation_for(actor,obj)
     # Model roles are broad; the app policy is the final authorization constraint.
     rule=next((r for r in rules if r.get("op")==f'{action.get("method")} {action.get("path")}' or r.get("op","").split(" ",1)[0:1]==[action.get("method")]),None)
     policy_match=None
     if rule:
      for allow in rule.get("allow",[]):
       role_ok=allow.get("role") in (actor["role"],"*")
       relation=allow.get("relation")
       relation_ok=not relation or relation in (rel,"same_tenant" if rel=="same_tenant_non_owner" else rel)
       if role_ok and relation_ok:policy_match=allow;break
     rows.append({"app":app,"actor":actor,"object":obj,"action":{"id":action.get("id"),"method":action.get("method"),"path":action.get("path")},"relation":rel,"model_role_allowed":True,"policy_rule":rule,"policy_allow_match":policy_match,"expected_authorized":bool(policy_match) if rule else None,"decision":"ALLOW" if policy_match else ("DENY" if rule else "UNKNOWN"),"truth_confidence":"policy_model_intersection" if rule else "incomplete_policy_mapping"})
 else:
  # crAPI policy explicitly declares actor roles and endpoint-level allow relations.
  for actor in actors:
   for rule in rules:
    op=rule.get("op","")
    method,path=(op.split(" ",1)+[""])[:2]
    for obj in objects or [None]:
     rel=relation_for(actor,obj)
     matched=None
     for allow in rule.get("allow",[]):
      if allow.get("role") not in (actor.get("role"),"*"):continue
      if allow.get("relation") and allow["relation"] not in (rel,"non_owner" if rel in ("same_tenant_non_owner","cross_tenant") else rel):continue
      matched=allow;break
     rows.append({"app":app,"actor":actor,"object":obj,"action":{"method":method,"path":path},"relation":rel,"policy_rule":rule,"policy_allow_match":matched,"expected_authorized":bool(matched),"decision":"ALLOW" if matched else "DENY","truth_confidence":"explicit_access_policy"})
 return rows

def build_flows(app, graph, workflows):
 rows=[]
 for entity, spec in (graph.get("entities") or {}).items():
  for t in spec.get("transitions",[]):
   rows.append({"app":app,"flow_id":f'{entity}:{t.get("id")}',"entity":entity,"transition_id":t.get("id"),"from":t.get("from"),"to":t.get("to"),"action":t.get("action"),"operation":t.get("operation"),"actor_constraint":t.get("actor"),"role":t.get("role"),"relation":t.get("relation"),"truth_source":"business_state_graph","status":t.get("status","declared")})
  for inv in spec.get("invariants",[]):
   rows.append({"app":app,"flow_id":f'{entity}:invariant:{inv.get("id")}',"entity":entity,"invariant_id":inv.get("id"),"condition":inv.get("condition") or inv.get("holds_if"),"description":inv.get("description"),"truth_source":"business_state_graph_invariant","status":inv.get("status","declared")})
 for wf in (workflows or {}).get("workflows",[]):
  for i,s in enumerate(wf.get("Steps",[])):
   rows.append({"app":app,"flow_id":wf.get("ID"),"flow_name":wf.get("Name"),"step_index":i,"step_id":f'{wf.get("ID")}:{i+1}',"action":s.get("Action"),"operation_id":s.get("OperationID"),"actor_id":s.get("Actor"),"object_id":s.get("ObjectID"),"precondition":s.get("Precondition"),"postcondition":s.get("Postcondition"),"truth_source":"workflow_definition"})
 return rows

def main():
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument("--app",choices=sorted(APPS),required=True)
 p.add_argument("--run-id",required=True)
 p.add_argument("--run-dir",type=Path)
 p.add_argument("--run-metadata",type=Path)
 p.add_argument("--enabled-flags")
 a=p.parse_args()
 cfg=APPS[a.app];base=cfg["base"]
 paths={k:(base/v if isinstance(v,str) else v) for k,v in cfg.items() if k in ("policy","graph","catalog","model","objects","workflows","ground_truth") and v}
 missing=[str(x) for x in paths.values() if not x.is_file()]
 if missing:raise SystemExit("Missing "+a.app+" white-box input(s): "+", ".join(missing))
 run_dir=(a.run_dir if a.run_dir and a.run_dir.is_absolute() else ROOT/a.run_dir) if a.run_dir else None
 enabled,flag_source=flags_from(a,run_dir)
 docs={k:load(v) for k,v in paths.items()}
 policy,graph,catalog=docs["policy"],docs["graph"],docs["catalog"]
 model=docs.get("model")
 objects_doc=docs.get("objects") or {}
 objects=objects_doc.get("objects",[])
 if isinstance(objects_doc.get("created"),dict):
  for owner,created in objects_doc["created"].items():
   for typ,val in created.items():
    if isinstance(val,dict) and "id" in val:objects.append({"ID":str(val["id"]),"ResourceType":typ,"OwnerID":owner})
 actors=actor_rows(a.app,model,policy)
 rso=build_rso(a.app,actors,objects,model,policy)
 workflows=docs.get("workflows")
 flows=build_flows(a.app,graph,workflows)
 flaws=[]
 for flaw in catalog.get("flaws",[]):
  flag=flaw.get("enabled_by") or flaw.get("id")
  is_enabled="ALL" in enabled or flag in enabled or flaw.get("id") in enabled
  flaws.append({"app":a.app,"case_id":flaw.get("id"),"family":flaw.get("family"),"subtype":flaw.get("subtype"),"flag":flag,"flag_enabled":is_enabled,"in_scope":flaw.get("in_scope",True),"expected_for_run":"ACTIVE_VULNERABILITY_EXPECTED" if is_enabled else "DISABLED_PATCHED_EXPECTED","oracle":flaw.get("oracle"),"method":flaw.get("method"),"path":flaw.get("endpoint"),"actors":flaw.get("actors"),"expected_safe_response":flaw.get("expected_safe_response"),"observed_when_enabled":flaw.get("observed_when_enabled"),"verification_status":"catalog_verified" if flaw.get("verified") else "unverified_catalog_entry","survey_ref":flaw.get("survey_ref")})
 source_hashes={k:digest(v) for k,v in paths.items()}
 out=ROOT/"evaluate"/"truth"/a.run_id/a.app
 dump(out/"rso_truth.jsonl",rso);dump(out/"flow_truth.jsonl",flows);dump(out/"flaw_truth.jsonl",flaws)
 manifest={"schema_version":"app-whitebox-truth/1.0","app":a.app,"app_id":cfg["app_id"],"run_id":a.run_id,"generated_at":datetime.now(timezone.utc).isoformat(),"enabled_flaws":enabled,"enabled_flaws_source":flag_source,"counts":{"actors":len(actors),"objects":len(objects),"rso":len(rso),"flows":len(flows),"flaws":len(flaws),"active_flaws":sum(x["flag_enabled"] for x in flaws)},"source_hashes":source_hashes,"notes":["UNKNOWN policy mappings remain UNKNOWN; do not coerce them to DENY.","crAPI catalog entries sourced from survey remain unverified until local replay evidence exists."]}
 (out/"manifest.json").write_text(json.dumps(manifest,indent=2)+"\n")
 print(json.dumps({"output":str(out.relative_to(ROOT)),"counts":manifest["counts"],"enabled_flaws":enabled},indent=2))
if __name__=="__main__":main()
