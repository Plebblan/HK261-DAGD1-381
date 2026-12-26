#!/usr/bin/env python3
"""Build canonical mock test suites for custom, crAPI, TenantDesk and ShopFlow."""
from __future__ import annotations
import argparse,json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
APPS={
 "custom":{"catalog":"lab-apps/custom/app/cyber-range/flaw_catalog.yaml","truth":"lab-apps/custom/app/cyber-range/ground_truth/ground_truth.yaml","graph":"lab-apps/custom/app/cyber-range/business_state_graph.yaml","app_id":"custom_mock"},
 "crapi":{"catalog":"lab-apps/crAPI/docs/flaw_catalog.yaml","truth":None,"graph":"lab-apps/crAPI/docs/business_state_graph.yaml","app_id":"crapi"},
 "tenantdesk":{"catalog":"lab-apps/custom_1/docs/tenantdesk/flaw_catalog_tenantdesk.yaml","truth":"lab-apps/custom_1/cyber-range/ground_truth/ground_truth.yaml","graph":"lab-apps/custom_1/cyber-range/business_state_graph_custom.yaml","app_id":"tenantdesk"},
 "shopflow":{"catalog":"lab-apps/custom_1/docs/shopflow/flaw_catalog_shopflow.yaml","truth":"lab-apps/custom_1/cyber-range/ground_truth/ground_truth.yaml","graph":"lab-apps/custom_1/cyber-range/business_state_graph_custom.yaml","app_id":"shopflow"},
}
def load(path):
 raw=path.read_text(encoding="utf-8")
 try:return json.loads(raw)
 except json.JSONDecodeError:
  import yaml
  return yaml.safe_load(raw)
def write(path,obj):
 path.parent.mkdir(parents=True,exist_ok=True)
 path.write_text(json.dumps(obj,indent=2,ensure_ascii=False)+"\n",encoding="utf-8")
def kind(family,subtype,oracle):
 if oracle=="state_invariant" or family=="F5":return "workflow_transition"
 if family=="F3" and subtype=="R":return "property_read"
 if family=="F3" and subtype=="W":return "property_write"
 if family in ("F1","F2","F4"):return "authorization"
 return "business_rule"
def add_graph_cases(cases,app,graph):
 # custom/crAPI use entities directly; custom_1 groups entity graphs by app.
 entities=graph.get("entities") or (graph.get("apps") or {}).get(app,{}).get("entities") or {}
 for entity,spec in entities.items():
  for transition in spec.get("transitions",[]) or []:
   op=transition.get("operation") or ""
   parts=op.split(" ",1)
   method,path=(parts[0],parts[1]) if len(parts)==2 else ("POST", "")
   cases.append({"test_id":f"{app}-FLOW-{transition.get('id')}","test_type":"workflow_transition","objective":f"Valid transition {entity}: {transition.get('from')} -> {transition.get('to')}","family":"F5","secondary_families":[],"target":{"method":method,"path":path,"operation_id":None,"object_id":None},"actor":{"test_actor":None,"reference_actor":None,"role":(transition.get("actor") or {}).get("role") or transition.get("role"),"tenant_id":None},"expected":{"ground_truth":"SAFE","safe_behavior":"Transition is allowed only when declared preconditions and actor constraints hold","vulnerable_behavior":None,"flag":None,"flag_state":"NOT_APPLICABLE"},"oracle":{"type":"state_invariant","conditions":{"from":transition.get("from"),"to":transition.get("to"),"action":transition.get("action")},"evidence_required":["attempted_edge","actor","before_state","after_state","response","invariant_results"]},"setup":[{"state":transition.get("from")}],"request":{"headers":{},"body":transition.get("request_body")},"provenance":{"graph_transition_id":transition.get("id"),"graph_ref":APPS[app]["graph"],"verification_status":"whitebox_graph_expected"}})
  negative=spec.get("negative_edges") or {}
  if negative.get("generate"):
   states=list((spec.get("states") or {}).keys())
   valid={(str(t.get("from")),str(t.get("to"))) for t in spec.get("transitions",[]) or []}
   excluded={tuple(x) for x in negative.get("exclude",[]) if isinstance(x,list) and len(x)==2}
   for src in states:
    for dst in states:
     if (src,dst) in valid or (src,dst) in excluded:continue
     cases.append({"test_id":f"{app}-NEG-{entity}-{src}-to-{dst}","test_type":"negative_transition","objective":f"Reject undeclared transition {entity}: {src} -> {dst}","family":"F5","secondary_families":[],"target":{"method":"POST","path":"","operation_id":None,"object_id":None},"actor":{"test_actor":None,"reference_actor":None,"role":None,"tenant_id":None},"expected":{"ground_truth":"SAFE","safe_behavior":"Reject transition and preserve state","vulnerable_behavior":None,"flag":None,"flag_state":"NOT_APPLICABLE"},"oracle":{"type":"state_invariant","conditions":{"from":src,"to":dst,"must_preserve_state":True},"evidence_required":["before_state","after_state","response"]},"setup":[{"state":src}],"request":{"headers":{},"body":{"target_state":dst}},"provenance":{"graph_ref":APPS[app]["graph"],"verification_status":"generated_from_negative_edges"}})
def main():
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument("--app",choices=["all",*APPS],default="all")
 p.add_argument("--output",type=Path,default=ROOT/"evaluate/mock_suites")
 a=p.parse_args()
 selected=APPS if a.app=="all" else {a.app:APPS[a.app]}
 for app,cfg in selected.items():
  catpath=ROOT/cfg["catalog"];catalog=load(catpath)
  truthpath=ROOT/cfg["truth"] if cfg["truth"] else None
  truth=load(truthpath) if truthpath and truthpath.exists() else {}
  graph=load(ROOT/cfg["graph"])
  gt_by_id={}
  for row in truth.get("cases",[]):
   if row.get("app",app)!=app:continue
   for key in (row.get("case_id"),row.get("flag")):
    if key:gt_by_id[str(key)]=row
  cases=[]
  for flaw in catalog.get("flaws",[]):
   if flaw.get("in_scope",True) is False:continue
   cid=flaw.get("case_id");gt=gt_by_id.get(str(cid)) if cid else None
   if gt is None:gt=gt_by_id.get(str(flaw.get("enabled_by") or flaw.get("id")),{})
   static=(app=="crapi")
   actors=flaw.get("actors") or {}
   actor_test=actors.get("test") or flaw.get("actor")
   actor_ref=actors.get("reference")
   method=flaw.get("method") or gt.get("method") or "GET"
   path=gt.get("path") or flaw.get("endpoint") or flaw.get("path") or ""
   oracle=flaw.get("oracle") or gt.get("oracle_type")
   evidence=gt.get("evidence_required",[])
   if not evidence:evidence=truth.get("family_profiles",{}).get(flaw.get("family"),{}).get("evidence_required",[])
   cases.append({"test_id":cid or flaw.get("id"),"test_type":kind(flaw.get("family"),flaw.get("subtype"),oracle),"objective":flaw.get("scenario") or flaw.get("survey_ref") or f"Exercise {flaw.get('id')} ({flaw.get('family')})","family":flaw.get("family"),"secondary_families":flaw.get("secondary_families",[]),"target":{"method":method,"path":path,"operation_id":flaw.get("operation_id") or gt.get("operation_id"),"object_id":flaw.get("object_id") or gt.get("object_id")},"actor":{"test_actor":actor_test,"reference_actor":actor_ref,"role":None,"tenant_id":None},"expected":{"ground_truth":"VULNERABLE","safe_behavior":flaw.get("expected_safe_response") or gt.get("expected_safe") or gt.get("expected_safe_status"),"vulnerable_behavior":flaw.get("observed_when_enabled") or flaw.get("observed_in_survey") or gt.get("observed_when_enabled"),"flag":None if static else flaw.get("id"),"flag_state":"STATIC" if static else "ENABLED"},"oracle":{"type":oracle,"conditions":gt.get("vulnerable_if",{}),"evidence_required":evidence},"setup":gt.get("setup_steps",[]),"request":{"headers":gt.get("request_headers",{}),"body":gt.get("request_body")},"provenance":{"catalog_case_id":cid,"catalog_id":flaw.get("id"),"catalog_ref":cfg["catalog"],"ground_truth_ref":cfg["truth"],"code_ref":flaw.get("code_ref"),"survey_ref":flaw.get("survey_ref"),"verification_status":"static_catalog_expectation_not_runtime_replayed" if static else gt.get("verification_status","catalog_declared_not_runtime_replayed"),"verified":flaw.get("verified",False)}})
  for gt in truth.get("cases",[]):
   if gt.get("app",app)!=app or not gt.get("is_benign"):continue
   cid=gt.get("case_id")
   cases.append({"test_id":cid,"test_type":"business_rule","objective":gt.get("scenario","Benign control"),"family":gt.get("family"),"secondary_families":gt.get("secondary_families",[]),"target":{"method":gt.get("method","GET"),"path":gt.get("path",""),"operation_id":gt.get("operation_id"),"object_id":gt.get("object_id")},"actor":{"test_actor":gt.get("attacker") or gt.get("test_actor"),"reference_actor":gt.get("victim"),"role":None,"tenant_id":gt.get("actor_tenant_id")},"expected":{"ground_truth":"SAFE","safe_behavior":gt.get("expected_safe") or gt.get("expected_safe_status"),"vulnerable_behavior":None,"flag":None,"flag_state":"NOT_APPLICABLE"},"oracle":{"type":gt.get("oracle_type"),"conditions":gt.get("vulnerable_if",{}),"evidence_required":gt.get("evidence_required",[])},"setup":gt.get("setup_steps",[]),"request":{"headers":gt.get("request_headers",{}),"body":gt.get("request_body")},"provenance":{"catalog_case_id":cid,"catalog_ref":cfg["catalog"],"ground_truth_ref":cfg["truth"],"verification_status":gt.get("verification_status","ground_truth_declared")}})
  add_graph_cases(cases,app,graph)
  suite={"schema_version":"universal-test-suite/1.0","suite_id":f"mock-{app}-v1","run_id":f"mock-{app}","application":{"app_id":cfg["app_id"],"adapter":app,"base_url":None},"source":{"kind":"mock","truth_ref":cfg["truth"] or cfg["catalog"],"catalog_ref":cfg["catalog"]},"case_count":len(cases),"summary":{"positive":sum(x["expected"]["ground_truth"]=="VULNERABLE" for x in cases),"benign":sum(x["expected"]["ground_truth"]=="SAFE" for x in cases),"workflow":sum(x["test_type"] in ("workflow_transition","negative_transition") for x in cases)},"cases":cases}
  out=a.output/app/"suite.json";write(out,suite);print(f"{app}: {len(cases)} cases -> {out}")
if __name__=="__main__":main()
