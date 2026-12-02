#!/usr/bin/env python3
"""Compile bounded Role-Session-Object and Flow evaluation suites."""
from __future__ import annotations
import argparse, hashlib, json
from collections import defaultdict
from pathlib import Path

def load_doc(path):
    raw=Path(path).read_bytes()
    try: return json.loads(raw)
    except json.JSONDecodeError:
        try: import yaml
        except ImportError as exc: raise SystemExit(f"{path}: YAML input requires PyYAML") from exc
        return yaml.safe_load(raw)

def read_sessions(path, actors):
    """Accept RunTrace session metadata or JSONL; bearer tokens are never accepted."""
    if path:
        raw=Path(path).read_text(encoding="utf-8")
        try: doc=json.loads(raw)
        except json.JSONDecodeError: doc=[json.loads(x) for x in raw.splitlines() if x.strip()]
        rows=[]
        if isinstance(doc,dict):
            rows.extend(doc.get("sessions",[]))
            for trace in doc.get("traces",[]): rows.extend(trace.get("sessions",[]))
        else:
            for row in doc:
                rows.extend(row.get("sessions",[]) if isinstance(row,dict) and "sessions" in row else [row])
    else:
        rows=[{"app":a["App"],"session_id":a["SessionID"],"actor_id":a["ID"],"active":a.get("Active",True),"source":"rso_model_fallback"} for a in actors]
    by_actor={(a["App"],a["ID"]):a for a in actors}; out=[]; seen=set()
    for s in rows:
        app=s.get("app") or s.get("App"); sid=s.get("session_id") or s.get("SessionID")
        aid=s.get("actor_id") or s.get("actor") or s.get("ActorID")
        actor=by_actor.get((app,aid))
        if not app or not sid or not actor: continue
        if (app,str(sid)) in seen: continue
        seen.add((app,str(sid)))
        out.append({"app":app,"session_id":str(sid),"actor_id":aid,"role":actor["Role"],
                    "tenant_id":actor["TenantID"],"active":bool(s.get("active",s.get("Active",True))),
                    "source":s.get("source","runtrace")})
    return sorted(out,key=lambda x:(x["app"],x["role"],x["session_id"]))

def relation(session,obj):
    if obj.get("OwnerID")==session["actor_id"]: return "owner"
    return "same_tenant_non_owner" if obj.get("TenantID")==session["tenant_id"] else "cross_tenant"

def rule_match(rule,session,rel,obj):
    if rule.get("role") not in (None,"*",session["role"]): return False
    relation_alias={"self":"owner","not_owner":"same_tenant_non_owner"}
    expected_relation=relation_alias.get(rule.get("relation"),rule.get("relation"))
    if expected_relation and expected_relation!=rel: return False
    if rule.get("tenant_scope")=="self" and obj.get("TenantID")!=session["tenant_id"]: return False
    if rule.get("state") is not None and obj.get("State") not in (rule["state"] if isinstance(rule["state"],list) else [rule["state"]]): return False
    return True

def expected_access(policy_rule,session,rel,obj):
    if not policy_rule: return False,"default_deny"
    for rule in policy_rule.get("deny",[]):
        if rule_match(rule,session,rel,obj): return False,"explicit_deny"
    for rule in policy_rule.get("allow",[]):
        if rule_match(rule,session,rel,obj):
            unresolved=sorted(set(rule)&{"when","edges","to","assignee_tenant","assignee_role","target_tenant","guard","price_source"})
            if unresolved: return None,"conditional_policy_requires_oracle:"+",".join(unresolved)
            return True,"explicit_allow"
    return False,"no_matching_allow_default_deny"

def build_rso_suite(sessions,model,objects_doc,policy,max_per_bucket=2):
    """Build R-S-O cases using active runtime sessions, their roles and owned objects."""
    actions=model["actions"]; objects=objects_doc.get("objects",[])+objects_doc.get("runtime_objects",[])
    rules={(app,r["op"]):r for app,spec in policy["apps"].items() for r in spec["rules"]}
    rows=[]; counts=defaultdict(int); skipped=defaultdict(int)
    for sess in sessions:
        if not sess.get("active"): skipped["inactive_session"]+=1; continue
        for obj in objects:
            if obj.get("App")!=sess["app"]: continue
            for action in actions:
                if action["App"]!=sess["app"] or action.get("resource_type")!=obj.get("ResourceType") or "{" not in action.get("path",""): continue
                op=action["method"].upper()+" "+action["path"]; pr=rules.get((sess["app"],op))
                if not pr: skipped["missing_policy_rule"]+=1; continue
                rel=relation(sess,obj); allow,reason=expected_access(pr,sess,rel,obj)
                tenant_rel="same_tenant" if obj.get("TenantID")==sess["tenant_id"] else "cross_tenant"
                bucket=(sess["app"],sess["role"],obj.get("ResourceType"),action["id"],rel,tenant_rel,obj.get("State"))
                if counts[bucket]>=max_per_bucket: continue
                counts[bucket]+=1
                if allow is None: skipped["conditional_policy"]+=1
                key="|".join(map(str,(sess["app"],sess["session_id"],action["id"],obj["ID"])))
                rows.append({"schema_version":"rso-role-session-object/1.0","rso_id":hashlib.sha256(key.encode()).hexdigest()[:16],
                    "app":sess["app"],"role":sess["role"],"session_id":sess["session_id"],"actor_id":sess["actor_id"],
                    "tenant_id":sess["tenant_id"],"operation":{"operation_id":action["id"],"method":action["method"],"path":action["path"]},
                    "object":{"object_id":obj["ID"],"object_type":obj["ResourceType"],"owner_id":obj.get("OwnerID"),
                              "tenant_id":obj.get("TenantID"),"state":obj.get("State")},
                    "relation":{"role_session":"session_authenticated_as_actor","session_actor":sess["actor_id"],
                                "object_owner":rel,"tenant":tenant_rel},
                    "expected_access":allow,"classification":"needs_review" if allow is None else ("positive" if allow else "negative"),
                    "policy_reason":reason,"provenance":{"session_source":sess.get("source"),"policy_operation":op}})
    return rows,dict(skipped)

def build_flow_suite(workflows,graph):
    transitions={}
    for app,spec in graph.get("apps",{}).items():
        for entity,ent in spec.get("entities",{}).items():
            for edge in ent.get("transitions",[]): transitions[(app,edge.get("workflow_action"))]={**edge,"entity":entity}
    out=[]
    for wf in workflows.get("workflows",[]):
        steps=[]
        for i,s in enumerate(wf.get("Steps",[])):
            edge=transitions.get((wf["App"],s["Action"]))
            steps.append({"step_index":i,"action":s["Action"],"precondition":s.get("Precondition",{}),
                          "postcondition":s.get("Postcondition"),"transition_id":edge.get("id") if edge else None,
                          "entity":edge.get("entity") if edge else None,"same_object_required":bool(edge and edge.get("entity"))})
        inv=[i for e in graph.get("apps",{}).get(wf["App"],{}).get("entities",{}).values()
             if e.get("workflow")==wf["ID"] for i in e.get("invariants",[])]
        out.append({"schema_version":"flow-contract/1.0","flow_id":wf["ID"],"app":wf["App"],"name":wf.get("Name"),
                    "steps":steps,"expected_step_count":len(steps),"transition_ids":[s["transition_id"] for s in steps if s["transition_id"]],
                    "invariants":inv,"coverage_contract":["ordered_steps","preconditions","postconditions","same_object_lineage","state_transitions"]})
    return out

def write_jsonl(path,rows):
    Path(path).parent.mkdir(parents=True,exist_ok=True)
    Path(path).write_text("".join(json.dumps(x,ensure_ascii=False,separators=(",",":"))+"\n" for x in rows),encoding="utf-8")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for flag in ("rso-model","objects","access-policy","workflows","state-graph"): p.add_argument("--"+flag,required=True,type=Path)
    p.add_argument("--sessions",type=Path);p.add_argument("--out-dir",required=True,type=Path);p.add_argument("--max-per-bucket",type=int,default=2)
    a=p.parse_args()
    if a.max_per_bucket<1:p.error("--max-per-bucket must be >= 1")
    model=load_doc(a.rso_model);sessions=read_sessions(a.sessions,model["actors"])
    rso,skipped=build_rso_suite(sessions,model,load_doc(a.objects),load_doc(a.access_policy),a.max_per_bucket)
    flow=build_flow_suite(load_doc(a.workflows),load_doc(a.state_graph));a.out_dir.mkdir(parents=True,exist_ok=True)
    write_jsonl(a.out_dir/"rso.truth.jsonl",rso);write_jsonl(a.out_dir/"flow.truth.jsonl",flow)
    manifest={"schema_version":"evaluation-suite/1.0","sessions":len(sessions),"active_sessions":sum(x["active"] for x in sessions),
      "rso_cases":len(rso),"rso_positive":sum(x["expected_access"] is True for x in rso),
      "rso_negative":sum(x["expected_access"] is False for x in rso),"rso_needs_review":sum(x["expected_access"] is None for x in rso),
      "flow_contracts":len(flow),"flow_steps":sum(x["expected_step_count"] for x in flow),"max_per_bucket":a.max_per_bucket,
      "skipped":skipped,"note":"Conditional policy rows remain needs_review; no speculative allow/deny labels."}
    (a.out_dir/"suite.manifest.json").write_text(json.dumps(manifest,indent=2,ensure_ascii=False)+"\n",encoding="utf-8")
    print(json.dumps(manifest,indent=2,ensure_ascii=False))
if __name__=="__main__":main()
