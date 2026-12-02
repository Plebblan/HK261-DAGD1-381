#!/usr/bin/env python3
"""Compile bounded Role–Session–Object and ordered Flow evaluation contracts."""
from __future__ import annotations
import argparse, hashlib, json, re, sys
from pathlib import Path

VERSION = "evaluation-suite/1.0"

def load_doc(path):
    raw = Path(path).read_text(encoding="utf-8")
    try: return json.loads(raw)
    except json.JSONDecodeError:
        try: import yaml
        except ImportError as exc: raise SystemExit("YAML input requires PyYAML; JSON is accepted without dependencies") from exc
        return yaml.safe_load(raw)

def rows(doc, key):
    value = doc.get(key, []) if isinstance(doc, dict) else []
    return value if isinstance(value, list) else []

def appval(x): return str(x.get("App", x.get("app", "")))
def idval(x): return str(x.get("ID", x.get("id", "")))
def rel(actor, obj):
    if actor.get("ID", actor.get("id")) == obj.get("OwnerID", obj.get("owner_id")): return "owner"
    if actor.get("TenantID", actor.get("tenant_id")) == obj.get("TenantID", obj.get("tenant_id")): return "same_tenant_non_owner"
    return "cross_tenant"

def rule_decision(rule, role, relation, actor, obj):
    matched_allow = False
    for item in rule.get("allow", []) or []:
        if item.get("role") not in (role, "*"): continue
        rel_req = item.get("relation")
        if rel_req and rel_req not in (relation, "self" if relation == "owner" else None): continue
        if item.get("tenant_scope") == "self" and actor.get("TenantID") != obj.get("TenantID"): continue
        if item.get("when"): return None, "conditional policy guard requires runtime evidence"
        matched_allow = True
    if matched_allow: return True, "matched allow rule"
    for item in rule.get("deny", []) or []:
        if item.get("role") not in (role, "*"): continue
        rel_req = item.get("relation")
        if rel_req and rel_req != relation: continue
        if item.get("when"): return None, "conditional deny guard requires runtime evidence"
        return False, "matched explicit deny rule"
    return False, "default deny; no allow rule matched"

def build_rso_suite(sessions, model, objects, policy):
    actors = {(appval(x), idval(x)): x for x in rows(model, "actors")}
    actions = rows(model, "actions")
    object_rows = rows(objects, "objects")
    rules = {}
    for app, cfg in (policy.get("apps") or {}).items():
        for rule in cfg.get("rules", []) or []: rules[(str(app), str(rule.get("op")))] = rule
    output, skipped, seen = [], {}, set()
    for session in sessions:
        app = str(session.get("app") or session.get("App") or "")
        sid = str(session.get("session_id") or session.get("SessionID") or "")
        actor_id = str(session.get("actor_id") or session.get("ActorID") or "")
        if session.get("active", session.get("Active", True)) is not True:
            skipped["inactive_session"] = skipped.get("inactive_session", 0) + 1; continue
        actor = actors.get((app, actor_id))
        if not actor or not sid:
            skipped["unresolved_session_actor"] = skipped.get("unresolved_session_actor", 0) + 1; continue
        role = actor.get("Role", actor.get("role"))
        for action in actions:
            if appval(action) != app: continue
            rtype = action.get("resource_type", "none")
            if rtype in ("none", None, ""): continue
            op = str(action.get("method", "GET")).upper() + " " + str(action.get("path", ""))
            rule = rules.get((app, op))
            if rule is None: continue
            for obj in object_rows:
                if appval(obj) != app or obj.get("ResourceType", obj.get("resource_type")) != rtype: continue
                relation = rel(actor, obj)
                expected, reason = rule_decision(rule, role, relation, actor, obj)
                rid = hashlib.sha256("|".join((app,sid,actor_id,action.get("id",""),idval(obj))).encode()).hexdigest()[:16]
                if rid in seen: continue
                seen.add(rid)
                output.append({
                    "schema_version":"normalized-rso-case/1.0","rso_id":"rso-"+rid,"app":app,
                    "session_id":sid,"role":role,"actor":{"actor_id":actor_id,"role":role,"tenant_id":actor.get("TenantID")},
                    "object":{"object_type":rtype,"object_id":idval(obj),"owner_id":obj.get("OwnerID"),
                              "tenant_id":obj.get("TenantID"),"state":obj.get("State")},
                    "operation":{"operation_id":action.get("id"),"method":action.get("method"),"path":action.get("path")},
                    "relation":relation,"expected_access":expected,"policy_reason":reason,
                    "review_required":expected is None,
                    "provenance":{"model_action":action.get("id"),"policy_rule":rule.get("id"),"session_source":"runtime_session_input"}
                })
    output.sort(key=lambda x:x["rso_id"])
    return output, skipped

def build_flow_suite(workflows, graph):
    transitions = {}
    invariants = {}
    for app, cfg in (graph.get("apps") or {}).items():
        for entity, spec in (cfg.get("entities") or {}).items():
            for edge in spec.get("transitions", []) or []:
                transitions[(app, str(edge.get("workflow_action")))] = (edge, entity)
            invariants[(app, entity)] = spec.get("invariants", []) or []
    output=[]
    for wf in rows(workflows,"workflows"):
        app=appval(wf); wid=str(wf.get("ID",wf.get("id","")))
        steps=[]
        entity_name=None
        for index, step in enumerate(wf.get("Steps", wf.get("steps", []))):
            action=str(step.get("Action",step.get("action","")))
            match=transitions.get((app,action))
            edge, entity = match if match else (None,None)
            entity_name = entity_name or entity
            pre=step.get("Precondition",step.get("precondition",{}))
            post=step.get("Postcondition",step.get("postcondition",{}))
            steps.append({"step_index":index,"action":action,"transition_id":edge.get("id") if edge else None,
                          "entity_type":entity,"allowed_roles":edge.get("roles",[]) if edge else pre.get("Role",[]) if isinstance(pre,dict) else [],
                          "from_states":edge.get("from",[]) if edge else pre.get("State",[]) if isinstance(pre,dict) else [],
                          "to_state":edge.get("to") if edge else post.get("State") if isinstance(post,dict) else None,
                          "preconditions":pre,"postconditions":post,"object_lineage":"same_object"})
        inv=invariants.get((app,entity_name),[])
        output.append({"schema_version":"normalized-flow-contract/1.0","flow_id":app+"::"+wid,
                       "app":app,"workflow_id":wid,"name":wf.get("Name",wf.get("name",wid)),
                       "entity_type":entity_name,"steps":steps,"expected_step_count":len(steps),
                       "invariants":inv,"lineage_requirement":"same_object_across_steps",
                       "provenance":{"workflow_source":"workflows_custom.yaml","state_graph_source":"business_state_graph_custom.yaml"}})
    return output

def write_jsonl(path, data):
    p=Path(path); p.parent.mkdir(parents=True,exist_ok=True)
    p.write_text("".join(json.dumps(x,ensure_ascii=False,sort_keys=True)+"\n" for x in data),encoding="utf-8")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--sessions",required=True,type=Path,help="Runtime session JSONL; tokens/cookies must be omitted")
    p.add_argument("--rso-model",required=True,type=Path);p.add_argument("--objects",required=True,type=Path)
    p.add_argument("--access-policy",required=True,type=Path);p.add_argument("--workflows",required=True,type=Path)
    p.add_argument("--state-graph",required=True,type=Path);p.add_argument("--out-dir",required=True,type=Path)
    p.add_argument("--max-rso",type=int,default=5000);a=p.parse_args()
    sessions=[]
    for n,line in enumerate(a.sessions.read_text(encoding="utf-8").splitlines(),1):
        if line.strip():
            item=json.loads(line)
            if any(k.lower() in {"token","access_token","refresh_token","cookie","authorization","password"} for k in item):
                raise SystemExit(f"{a.sessions}:{n}: credential field is forbidden; pass opaque session metadata only")
            sessions.append(item)
    model,objects,policy,wfs,graph=[load_doc(x) for x in (a.rso_model,a.objects,a.access_policy,a.workflows,a.state_graph)]
    rso,skipped=build_rso_suite(sessions,model,objects,policy)
    if a.max_rso < 1: p.error("--max-rso must be positive")
    if len(rso)>a.max_rso: raise SystemExit(f"RSO suite has {len(rso)} rows > --max-rso={a.max_rso}; narrow sessions/actions/seed explicitly")
    flow=build_flow_suite(wfs,graph)
    out=a.out_dir;write_jsonl(out/"rso.truth.jsonl",rso);write_jsonl(out/"flow.truth.jsonl",flow)
    hashes={str(x):hashlib.sha256(x.read_bytes()).hexdigest() for x in
            (a.sessions,a.rso_model,a.objects,a.access_policy,a.workflows,a.state_graph)}
    manifest={"schema_version":VERSION,"rso_cases":len(rso),"flow_contracts":len(flow),
              "rso_expected_allow":sum(x["expected_access"] is True for x in rso),
              "rso_expected_deny":sum(x["expected_access"] is False for x in rso),
              "rso_needs_review":sum(x["expected_access"] is None for x in rso),
              "skipped_sessions":skipped,"input_sha256":hashes,
              "outputs":["rso.truth.jsonl","flow.truth.jsonl"]}
    (out/"suite.manifest.json").write_text(json.dumps(manifest,indent=2,ensure_ascii=False)+"\n",encoding="utf-8")
    print(json.dumps(manifest,indent=2,ensure_ascii=False));return 0
if __name__=="__main__":sys.exit(main())
