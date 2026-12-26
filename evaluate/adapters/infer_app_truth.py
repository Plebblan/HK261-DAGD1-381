#!/usr/bin/env python3
"""White-box inference adapters for Custom and crAPI."""
from __future__ import annotations
import argparse,hashlib,json,re
from datetime import datetime,timezone
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
APPS={
 "custom":{"base":ROOT/"lab-apps/custom/app/cyber-range","policy":"access_policy.yaml","graph":"business_state_graph.yaml","catalog":"flaw_catalog.yaml","truth":"ground_truth/ground_truth.yaml","model":"model/rso.yaml","objects":"seed/objects.json","workflows":"workflows/workflows.yaml"},
 "crapi":{"base":ROOT/"lab-apps/crAPI/docs","policy":"access_policy.yaml","graph":"business_state_graph.yaml","catalog":"flaw_catalog.yaml","model":None,"objects":ROOT/"lab-apps/crAPI/cyber-range/seeds/crapi_seed.json","workflows":None}
}
def load(p):
 raw=p.read_bytes()
 try:return json.loads(raw)
 except Exception:
  import yaml
  return yaml.safe_load(raw)
def dump(p,rows):
 p.parent.mkdir(parents=True,exist_ok=True)
 with p.open("w",encoding="utf-8") as f:
  for x in rows:f.write(json.dumps(x,ensure_ascii=False,sort_keys=True)+"\n")
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def get_flags(args,run_dir,app):
 # crAPI has no feature-flag mechanism: its catalog is the static ground truth.
 if app=="crapi":return None,"static_catalog_no_flags"
 if args.enabled_flags is not None:
  v=args.enabled_flags.strip()
  return ([] if v.upper() in ("NONE","") else ["ALL"] if v.upper()=="ALL" else sorted(set(re.split(r"[,;\s]+",v)))),"cli"
 candidates=[]
 if args.run_metadata:candidates.append(args.run_metadata if args.run_metadata.is_absolute() else ROOT/args.run_metadata)
 if run_dir:candidates += [run_dir/"run.json",run_dir/"manifest.json",run_dir/"trace_results.json",*run_dir.glob("*.json")]
 for p in candidates:
  if not p.is_file():continue
  try:d=load(p)
  except Exception:continue
  if isinstance(d,dict) and d.get("enabled_flaws") is not None:
   v=d["enabled_flaws"]
   return ([] if v=="NONE" else re.split(r"[,;\s]+",v) if isinstance(v,str) else sorted(set(v))),str(p)
  if isinstance(d,dict):
   vals=[]
   for k in ("traces","results"):
    if isinstance(d.get(k),list):
     vals += [x.get("enabled_flaws") for x in d[k] if isinstance(x,dict) and x.get("enabled_flaws") is not None]
   if vals:
    merged=set()
    for v in vals:merged.update([] if v=="NONE" else re.split(r"[,;\s]+",v) if isinstance(v,str) else v)
    return sorted(merged),str(p)
 return ["ALL"],"default_all"
def policy_rule(policy,method,path):
 op=f"{method} {path}"
 for r in policy.get("rules",[]):
  if r.get("op")==op:return r
 # Match route templates conservatively by method and normalized placeholder positions.
 for r in policy.get("rules",[]):
  if r.get("op","").split(" ",1)[0]==method:return r
 return None
def custom_rso(model,policy,objects):
 rows=[]
 actors=model.get("actors",[])
 for actor in actors:
  for action in model.get("actions",[]):
   if action.get("App","").lower() not in ("custom","custom_mock",""):continue
   if actor.get("Role") not in action.get("roles",[]) and "*" not in action.get("roles",[]):continue
   resource_type=action.get("resource_type")
   candidates=[o for o in objects if resource_type in ("any",o.get("ResourceType"))] if resource_type not in (None,"none") else [None]
   for obj in candidates:
    rel="unknown"
    if obj:
     if obj.get("OwnerID")==actor.get("ID"):rel="owner"
     elif obj.get("TenantID") and actor.get("TenantID"):rel="same_tenant_non_owner" if obj["TenantID"]==actor["TenantID"] else "cross_tenant"
    rule=policy_rule(policy,action.get("method",""),action.get("path",""))
    allow=None
    if rule:
     for candidate in rule.get("allow",[]):
      if candidate.get("role") not in (actor.get("Role"),"*"):continue
      relation=candidate.get("relation")
      if relation and relation not in (rel,"same_tenant" if rel=="same_tenant_non_owner" else rel):continue
      allow=candidate;break
    rows.append({"app":"custom","actor_id":actor.get("ID"),"role":actor.get("Role"),"session_id":actor.get("SessionID"),"object_id":obj.get("ID") if obj else None,"relation":rel,"action_id":action.get("id"),"method":action.get("method"),"path":action.get("path"),"expected_authorized":bool(allow) if rule else None,"decision":"ALLOW" if allow else ("DENY" if rule else "UNKNOWN"),"policy_rule":rule,"truth_source":"rso_model+access_policy+seed_objects"})
 return rows
def crapi_rso(policy,catalog):
 rows=[]
 for flaw in catalog.get("flaws",[]):
  actors=flaw.get("actors") or {}
  test=actors.get("test") or flaw.get("actor")
  ref=actors.get("reference")
  method=flaw.get("method","GET");path=flaw.get("endpoint","")
  rule=policy_rule(policy,method,path)
  rows.append({"app":"crapi","actor_id":test,"reference_actor_id":ref,"role":(policy.get("actors",{}).get(test) or {}).get("role"),"object_owner":flaw.get("object_owner") or ref,"object_id":None,"relation":"owner" if test and test==ref else "non_owner" if ref else "not_applicable","action_id":flaw.get("id"),"method":method,"path":path,"expected_authorized":None,"decision":"VULNERABLE_CASE" if flaw.get("in_scope",True) else "OUT_OF_SCOPE","policy_rule":rule,"tenant_id":None,"truth_source":"static_flaw_catalog+access_policy","note":"crAPI has no tenant dimension; authorization oracle is actor/object ownership only"})
 return rows
def graph_flows(app,graph):
 rows=[]
 for entity,spec in (graph.get("entities") or {}).items():
  transitions=spec.get("transitions",[])
  for t in transitions:
   rows.append({"app":app,"flow_id":f'{entity}:{t.get("id")}','entity':entity,"transition_id":t.get("id"),"from":t.get("from"),"to":t.get("to"),"operation":t.get("operation"),"action":t.get("action"),"actor":t.get("actor"),"truth_source":"business_state_graph"})
  # Explicitly materialize invalid edges as negative tests where the graph requests them.
  if (spec.get("negative_edges") or {}).get("generate"):
   states=list((spec.get("states") or {}).keys())
   valid={(str(t.get("from")),str(t.get("to"))) for t in transitions}
   for src in states:
    for dst in states:
     if (src,dst) not in valid and [src,dst] not in (spec.get("negative_edges") or {}).get("exclude",[]):
      rows.append({"app":app,"flow_id":f"{entity}:NEG:{src}->{dst}","entity":entity,"from":src,"to":dst,"negative":True,"truth_source":"generated_negative_edge","expected":"REJECT_AND_PRESERVE_STATE"})
  for inv in spec.get("invariants",[]):
   rows.append({"app":app,"flow_id":f'{entity}:INV:{inv.get("id")}','entity':entity,"invariant_id":inv.get("id"),"condition":inv.get("condition") or inv.get("holds_if"),"description":inv.get("description"),"truth_source":"business_state_graph_invariant"})
 return rows
def main():
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument("--app",choices=sorted(APPS),required=True);p.add_argument("--run-id",required=True)
 p.add_argument("--run-dir",type=Path);p.add_argument("--run-metadata",type=Path);p.add_argument("--enabled-flags")
 a=p.parse_args();cfg=APPS[a.app];base=cfg["base"]
 paths={k:(base/v if isinstance(v,str) else v) for k,v in cfg.items() if k in ("policy","graph","catalog","truth","model","objects","workflows") and v}
 missing=[str(v) for v in paths.values() if not v.is_file()]
 if missing:raise SystemExit("Missing white-box sources: "+", ".join(missing))
 run_dir=(a.run_dir if a.run_dir and a.run_dir.is_absolute() else ROOT/a.run_dir) if a.run_dir else None
 enabled,flag_source=get_flags(a,run_dir,a.app)
 docs={k:load(v) for k,v in paths.items()};policy=docs["policy"];graph=docs["graph"];catalog=docs["catalog"]
 if a.app=="crapi":
  rso=crapi_rso(policy,catalog)
 else:
  model=docs["model"];objdoc=docs["objects"];objects=objdoc.get("objects",[])
  rso=custom_rso(model,policy,objects)
 flows=graph_flows(a.app,graph)
 truth_by_case={x.get("case_id"):x for x in docs.get("truth",{}).get("cases",[])}
 flaws=[]
 for flaw in catalog.get("flaws",[]):
  truth_case=truth_by_case.get(flaw.get("case_id"),{})
  flag=flaw.get("enabled_by") or flaw.get("id")
  active=True if a.app=="crapi" else ("ALL" in enabled or flag in enabled or flaw.get("id") in enabled)
  flaws.append({"app":a.app,"case_id":flaw.get("case_id") or flaw.get("id"),"catalog_id":flaw.get("id"),"family":flaw.get("family"),"subtype":flaw.get("subtype"),"flag":None if a.app=="crapi" else flag,"flag_state":"STATIC" if a.app=="crapi" else "ENABLED" if active else "DISABLED","expected_for_run":"VULNERABLE" if active else "SAFE","expected_safe_response":flaw.get("expected_safe_response"),"observed_vulnerable":flaw.get("observed_in_survey") or flaw.get("observed_when_enabled"),"method":flaw.get("method"),"path":truth_case.get("path") or flaw.get("endpoint"),"actors":flaw.get("actors") or flaw.get("actor"),"oracle":flaw.get("oracle"),"verified":flaw.get("verified",False),"verification_status":"static_catalog_ground_truth" if a.app=="crapi" else "flag_conditioned_catalog_expectation","source":"flaw_catalog"})
 hashes={k:sha(v) for k,v in paths.items()}
 out=ROOT/"evaluate"/"truth"/a.run_id/a.app
 dump(out/"rso_truth.jsonl",rso);dump(out/"flow_truth.jsonl",flows);dump(out/"flaw_truth.jsonl",flaws)
 manifest={"schema_version":"app-whitebox-truth/1.1","app":a.app,"run_id":a.run_id,"generated_at":datetime.now(timezone.utc).isoformat(),"flag_mode":"static_no_flags" if a.app=="crapi" else "runtime_flag_conditioned","enabled_flaws":enabled,"enabled_flaws_source":flag_source,"counts":{"rso":len(rso),"flows":len(flows),"flaws":len(flaws),"active_flaws":sum(x["expected_for_run"]=="VULNERABLE" for x in flaws)},"source_hashes":hashes,"tenant_model":False if a.app=="crapi" else True}
 (out/"manifest.json").write_text(json.dumps(manifest,indent=2,ensure_ascii=False)+"\n")
 print(json.dumps({"output":str(out.relative_to(ROOT)),"counts":manifest["counts"],"flag_mode":manifest["flag_mode"]},indent=2))
if __name__=="__main__":main()
