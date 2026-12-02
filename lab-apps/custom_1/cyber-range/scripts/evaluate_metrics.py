#!/usr/bin/env python3
"""Offline evaluator for detector findings, typed RSO relations and Flow reports."""
from __future__ import annotations
import argparse,json,sys
from collections import defaultdict
from pathlib import Path

def read_jsonl(path):
    if path is None:return []
    rows=[]
    for n,line in enumerate(path.read_text(encoding="utf-8").splitlines(),1):
        if not line.strip():continue
        try:r=json.loads(line)
        except json.JSONDecodeError as e:raise SystemExit(f"{path}:{n}: {e}")
        if not isinstance(r,dict):raise SystemExit(f"{path}:{n}: expected object")
        rows.append(r)
    return rows
def ratio(n,d):return round(n/d,4) if d else None
def f1(p,r):return round(2*p*r/(p+r),4) if p is not None and r is not None and p+r else None
def app_of(e):
    if e.get("app"):return str(e["app"])
    m=e.get("metadata") or {}; t=m.get("target_id") or e.get("target_id")
    return t if t in {"tenantdesk","shopflow"} else None
def case_of(e):
    if e.get("case_id"):return str(e["case_id"])
    req=e.get("request_redacted") or {}; h=req.get("headers",{}) if isinstance(req,dict) else {}
    return h.get("x-lab-case-id") or h.get("X-Lab-Case-Id")
def forwarded(e):
    return e.get("gateway_verdict",e.get("verdict"))=="forwarded" and bool(e.get("valid_request",e.get("valid",False)))
def relkey(x):
    fields=("app","subject_type","subject_id","predicate","object_type","object_id")
    miss=[k for k in fields if x.get(k) in (None,"")]
    if miss:raise ValueError("RSO relation missing "+", ".join(miss))
    return tuple(str(x[k]) for k in fields)
def rso_metrics(truth_rows,pred_rows):
    truth={}; pred={}; unknown=0
    for x in truth_rows:
        k=relkey(x)
        if k in truth:raise SystemExit(f"duplicate RSO truth tuple: {k}")
        truth[k]=x
    for x in pred_rows:
        if x.get("status")=="unknown":unknown+=1;continue
        if x.get("status") in {"absent","deny","false"} or x.get("is_present") is False:continue
        pred[relkey(x)]=x
    tp=set(truth)&set(pred); fp=set(pred)-set(truth); fn=set(truth)-set(pred)
    p,r=ratio(len(tp),len(tp)+len(fp)),ratio(len(tp),len(tp)+len(fn)); groups={}; scores=[]
    for name in sorted({k[3] for k in truth}|{k[3] for k in pred}):
        t={k for k in truth if k[3]==name}; q={k for k in pred if k[3]==name}
        pp,rr=ratio(len(t&q),len(q)),ratio(len(t&q),len(t)); score=f1(pp,rr)
        groups[name]={"tp":len(t&q),"fp":len(q-t),"fn":len(t-q),"precision":pp,"recall":rr,"f1":score}
        if score is not None:scores.append(score)
    return {"tp":len(tp),"fp":len(fp),"fn":len(fn),"precision":p,"recall":r,"f1":f1(p,r),
      "macro_f1_by_predicate":ratio(sum(scores),len(scores)),"relation_coverage":r,
      "unknown_predictions_excluded":unknown,"truth_relations":len(truth),"predicted_positive_relations":len(pred),"by_predicate":groups}
def rso_session_metrics(truth_rows,pred_rows):
    """Evaluate Role–Session–Object allow/deny decisions; unknown is an abstention."""
    truth={}
    for row in truth_rows:
        rid=row.get("rso_id")
        if not rid: raise ValueError("Role–Session–Object truth row missing rso_id")
        if rid in truth: raise SystemExit(f"duplicate RSO case id: {rid}")
        truth[rid]=row
    predicted={}
    for row in pred_rows:
        rid=row.get("rso_id")
        if not rid: continue
        decision=row.get("predicted_access",row.get("decision"))
        if decision in ("allow","allowed",True): decision=True
        elif decision in ("deny","denied",False): decision=False
        else: decision=None
        predicted[rid]=decision
    tp_allow=fp_allow=fn_allow=tp_deny=fp_deny=fn_deny=abstain=0
    for rid,row in truth.items():
        expected=row.get("expected_access")
        if expected is None: continue
        if rid not in predicted: abstain+=1; continue
        got=predicted[rid]
        if got is None: abstain+=1
        elif expected is True and got is True: tp_allow+=1
        elif expected is True and got is False: fn_allow+=1; fp_deny+=1
        elif expected is False and got is False: tp_deny+=1
        elif expected is False and got is True: fn_deny+=1; fp_allow+=1
    unmatched=sum(1 for rid in predicted if rid not in truth and predicted[rid] is not None)
    allow_precision=ratio(tp_allow,tp_allow+fp_allow)
    deny_precision=ratio(tp_deny,tp_deny+fp_deny)
    decided=len(truth)-sum(1 for x in truth.values() if x.get("expected_access") is None)-abstain
    denominator=len(truth)-sum(1 for x in truth.values() if x.get("expected_access") is None)
    return {"semantics":"Role–Session–Object access decision; true=allow, false=deny, null=abstain",
      "allow":{"tp":tp_allow,"fp":fp_allow,"fn":fn_allow,"precision":allow_precision,"recall":ratio(tp_allow,tp_allow+fn_allow)},
      "deny":{"tp":tp_deny,"fp":fp_deny,"fn":fn_deny,"precision":deny_precision,"recall":ratio(tp_deny,tp_deny+fn_deny)},
      "false_allow_security_errors":fp_allow,"false_deny_errors":fp_deny,
      "decision_accuracy":ratio(tp_allow+tp_deny,decided),"decision_coverage":ratio(decided,denominator),
      "abstentions_or_missing":abstain,"unmatched_predictions":unmatched,
      "unresolved_truth_excluded":len(truth)-denominator,"truth_cases":len(truth),"prediction_cases":len(predicted)}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--ground-truth",required=True,type=Path);p.add_argument("--findings",required=True,type=Path)
    p.add_argument("--events",action="append",type=Path,default=[])
    p.add_argument("--split",choices=("all","development","held-out","heldout"),default="development")
    p.add_argument("--coverage-report",type=Path);p.add_argument("--rso-truth",type=Path);p.add_argument("--rso-predictions",type=Path)
    p.add_argument("--out",required=True,type=Path);a=p.parse_args()
    split="held-out" if a.split=="heldout" else a.split
    gtrows=read_jsonl(a.ground_truth); findings=read_jsonl(a.findings); events=[x for f in a.events for x in read_jsonl(f)]
    if split!="all":gtrows=[x for x in gtrows if x.get("split")==split]
    gt={}
    for x in gtrows:
        k=(x["app"],x["case_id"])
        if k in gt:raise SystemExit(f"duplicate GT key {k}")
        gt[k]=x
    probed=set()
    for e in events:
        app,cid=app_of(e),case_of(e)
        if app and cid and forwarded(e) and (app,cid) in gt:probed.add((app,cid))
    found=defaultdict(list); orphan=[]
    for x in findings:
        app,cid=x.get("app"),x.get("case_id") or x.get("matched_case_id")
        key=(str(app),str(cid)) if app and cid else None
        if not key or key not in gt:
            if x.get("is_finding",True):orphan.append(x)
        elif x.get("is_finding",True):found[key].append(x)
    tp=fp=fn=tn=unprobed_benign=benign_fp=0; fam=defaultdict(lambda:{"tp":0,"fp":0,"fn":0,"tn":0}); apps=defaultdict(lambda:{"tp":0,"fp":0,"fn":0,"tn":0})
    family_ok=detected_pos=ev_need=ev_have=0
    for key,c in gt.items():
        reports=found.get(key,[]);detected=bool(reports);positive=c["label"]=="positive"; app,family=key[0],c["family"]
        if positive and detected:
            tp+=1;fam[family]["tp"]+=1;apps[app]["tp"]+=1;detected_pos+=1
            if any(x.get("family")==family for x in reports):family_ok+=1
            required=c.get("oracle",{}).get("evidence_required") or []
            for report in reports:
                evidence=report.get("evidence") or {}
                if isinstance(evidence,list):evidence={k:True for k in evidence}
                ev_need+=len(required);ev_have+=sum(bool(evidence.get(k)) for k in required)
        elif positive:fn+=1;fam[family]["fn"]+=1;apps[app]["fn"]+=1
        elif detected:fp+=1;benign_fp+=1;fam[family]["fp"]+=1;apps[app]["fp"]+=1
        elif key in probed:tn+=1;fam[family]["tn"]+=1;apps[app]["tn"]+=1
        else:unprobed_benign+=1
    fp+=len(orphan);precision,recall=ratio(tp,tp+fp),ratio(tp,tp+fn)
    out={"metrics_version":"2.2","metric_priority":["precision","false_positive_rate","evidence_field_completeness","rso_false_allow_rate","flow_same_object_lineage","flow_ordered_completion","recall_end_to_end","probe_coverage"],"case_detection":{"tp":tp,"fp":fp,"fn":fn,"tn":tn,
      "precision":precision,"recall_end_to_end":recall,"f1":f1(precision,recall),
      "false_positive_rate":ratio(benign_fp,benign_fp+tn),"specificity":ratio(tn,tn+benign_fp),
      "unprobed_planted_fn":sum(1 for k,c in gt.items() if c["label"]=="positive" and k not in probed),
      "unprobed_benign_excluded_from_tn":unprobed_benign,"orphan_findings_as_fp":len(orphan),
      "family_accuracy_on_detected_positives":ratio(family_ok,detected_pos),
      "evidence_field_completeness":ratio(ev_have,ev_need)},
      "probe_coverage":{"planted":ratio(sum(1 for k,c in gt.items() if c["label"]=="positive" and k in probed),sum(1 for c in gt.values() if c["label"]=="positive")),
        "benign":ratio(sum(1 for k,c in gt.items() if c["label"]=="negative" and k in probed),sum(1 for c in gt.values() if c["label"]=="negative")),
        "valid_forwarded_requests":sum(1 for e in events if forwarded(e)),"requests_per_true_positive":ratio(sum(1 for e in events if forwarded(e)),tp)},
      "by_family":{},"by_app":{},"scope":{"split":split,"ground_truth_cases":len(gt),"findings":len(findings),"events":len(events)}}
    for name,v in fam.items():
        pp,rr=ratio(v["tp"],v["tp"]+v["fp"]),ratio(v["tp"],v["tp"]+v["fn"])
        out["by_family"][name]={**v,"precision":pp,"recall":rr,"f1":f1(pp,rr)}
    for name,v in apps.items():
        pp,rr=ratio(v["tp"],v["tp"]+v["fp"]),ratio(v["tp"],v["tp"]+v["fn"])
        out["by_app"][name]={**v,"precision":pp,"recall":rr,"f1":f1(pp,rr)}
    scores=[x["f1"] for x in out["by_family"].values() if x["f1"] is not None]
    out["case_detection"]["macro_f1_by_family"]=ratio(sum(scores),len(scores))
    if bool(a.rso_truth)!=bool(a.rso_predictions):p.error("supply both --rso-truth and --rso-predictions")
    if a.rso_truth:
        rso_truth_rows=read_jsonl(a.rso_truth);rso_pred_rows=read_jsonl(a.rso_predictions)
        if rso_truth_rows and "rso_id" in rso_truth_rows[0]:
            out["rso_inference"]=rso_session_metrics(rso_truth_rows,rso_pred_rows)
        else:
            out["rso_inference"]=rso_metrics(rso_truth_rows,rso_pred_rows)
    if a.coverage_report:
        cov=json.loads(a.coverage_report.read_text(encoding="utf-8"));out["flow_coverage"]=cov;overall=cov.get("overall",{})
        out["safety_gate"]={"violations":overall.get("safety_gate_violations"),"pass":overall.get("safety_gate_violations")==0,"gateway_denials":overall.get("gateway_denials")}
    a.out.parent.mkdir(parents=True,exist_ok=True);a.out.write_text(json.dumps(out,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    print(json.dumps(out,ensure_ascii=False,indent=2));return 0
if __name__=="__main__":sys.exit(main())
