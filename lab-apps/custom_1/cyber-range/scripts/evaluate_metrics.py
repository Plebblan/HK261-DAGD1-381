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
def label_of(case):
    label=case.get("label")
    if label in ("positive","negative"):return label
    classification=case.get("classification_truth") or {}
    if "expected_vulnerable_for_this_run" in classification:
        return "positive" if classification["expected_vulnerable_for_this_run"] else "negative"
    if classification.get("is_benign") is True:return "negative"
    if classification.get("is_vulnerable") is True:return "positive"
    expected=case.get("expected_for_run")
    if expected in ("VULNERABLE","positive"):return "positive"
    if expected in ("SAFE","negative"):return "negative"
    return None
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
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--ground-truth",required=True,type=Path);p.add_argument("--findings",required=True,type=Path)
    p.add_argument("--events",action="append",type=Path,default=[])
    p.add_argument("--app",action="append",help="Limit scoring to this app; repeat for multiple apps")
    p.add_argument("--split",choices=("all","development","held-out","heldout"),default="development")
    p.add_argument("--coverage-report",type=Path);p.add_argument("--rso-truth",type=Path);p.add_argument("--rso-predictions",type=Path)
    p.add_argument("--out",required=True,type=Path);a=p.parse_args()
    split="held-out" if a.split=="heldout" else a.split
    gtrows=read_jsonl(a.ground_truth); findings=read_jsonl(a.findings); events=[x for f in a.events for x in read_jsonl(f)]
    # Only primary findings count; a secondary carries its primary's verdict and would count one leak twice.
    secondaries=[x for x in findings if x.get("finding_class")=="secondary" or x.get("primary_finding_id")]
    findings=[x for x in findings if not (x.get("finding_class")=="secondary" or x.get("primary_finding_id"))]
    if a.app:
        selected=set(a.app)
        gtrows=[x for x in gtrows if str(x.get("app")) in selected]
        findings=[x for x in findings if str(x.get("app")) in selected]
        events=[x for x in events if app_of(x) in selected]
    if split!="all":gtrows=[x for x in gtrows if x.get("split")==split]
    all_gtrows=gtrows
    unknown_gtrows=[]
    gt={}
    for x in all_gtrows:
        x["label"]=label_of(x)
        if x["label"] is None:
            unknown_gtrows.append(x)
            continue
        k=(x["app"],x["case_id"])
        if k in gt:raise SystemExit(f"duplicate GT key {k}")
        gt[k]=x
    unknown_keys={(str(x.get("app")),str(x.get("case_id"))) for x in unknown_gtrows}
    probed=set()
    for e in events:
        app,cid=app_of(e),case_of(e)
        if app and cid and forwarded(e) and (app,cid) in gt:probed.add((app,cid))
    found=defaultdict(list); orphan=[]; unknown_findings=[]; unknown_found=defaultdict(list)
    for x in findings:
        app,cid=x.get("app"),x.get("case_id") or x.get("matched_case_id")
        key=(str(app),str(cid)) if app and cid else None
        if key and key in unknown_keys:
            if x.get("is_finding",True):
                unknown_findings.append(x)
                unknown_found[key].append(x)
        elif not key or key not in gt:
            if x.get("is_finding",True):orphan.append(x)
        elif x.get("is_finding",True):found[key].append(x)
    tp=fp=fn=tn=unprobed_benign=benign_fp=0; fam=defaultdict(lambda:{"tp":0,"fp":0,"fn":0,"tn":0}); apps=defaultdict(lambda:{"tp":0,"fp":0,"fn":0,"tn":0})
    family_ok=detected_pos=ev_need=ev_have=0; case_results=[]
    for key,c in gt.items():
        reports=found.get(key,[]);detected=bool(reports);positive=c["label"]=="positive"; app,family=key[0],c["family"]
        required=c.get("oracle",{}).get("evidence_required") or []
        case_evidence_need=0;case_evidence_have=0
        if positive and detected:
            tp+=1;fam[family]["tp"]+=1;apps[app]["tp"]+=1;detected_pos+=1
            if any(x.get("family")==family for x in reports):family_ok+=1
            for report in reports:
                evidence=report.get("evidence") or {}
                if isinstance(evidence,list):evidence={k:True for k in evidence}
                case_evidence_need+=len(required);case_evidence_have+=sum(bool(evidence.get(k)) for k in required)
            ev_need+=case_evidence_need;ev_have+=case_evidence_have
            outcome="TP"
        elif positive:
            fn+=1;fam[family]["fn"]+=1;apps[app]["fn"]+=1;outcome="FN"
        elif detected:
            fp+=1;benign_fp+=1;fam[family]["fp"]+=1;apps[app]["fp"]+=1;outcome="FP"
        elif key in probed:
            tn+=1;fam[family]["tn"]+=1;apps[app]["tn"]+=1;outcome="TN"
        else:
            unprobed_benign+=1;outcome="UNPROBED_NEGATIVE"
        case_results.append({"app":app,"case_id":c["case_id"],"canonical_case_id":c.get("canonical_case_id"),"flaw_id":c.get("flaw_id") or c.get("flag") or c["case_id"],"family":family,"label":c["label"],"flag":c.get("flag"),"ground_truth_source":c.get("ground_truth_source"),"requires_human_review":c.get("requires_human_review",False),"detected":detected,"outcome":outcome,"evidence_required":required,"evidence_present":case_evidence_have,"evidence_total":case_evidence_need})
    for c in unknown_gtrows:
        key=(str(c.get("app")),str(c.get("case_id")))
        reports=unknown_found.get(key,[])
        case_results.append({"app":key[0],"case_id":c.get("case_id"),"canonical_case_id":c.get("canonical_case_id"),"flaw_id":c.get("flaw_id") or c.get("flag") or c.get("case_id"),"family":c.get("family"),"label":"unknown","flag":c.get("flag"),"ground_truth_source":c.get("ground_truth_source"),"requires_human_review":True,"detected":bool(reports),"outcome":"UNSCORED","evidence_required":[],"evidence_present":0,"evidence_total":0})
    fp+=len(orphan);precision,recall=ratio(tp,tp+fp),ratio(tp,tp+fn)
    out={"metrics_version":"2.1","case_detection":{"tp":tp,"fp":fp,"fn":fn,"tn":tn,
      "precision":precision,"recall_end_to_end":recall,"f1":f1(precision,recall),
      "false_positive_rate":ratio(benign_fp,benign_fp+tn),"specificity":ratio(tn,tn+benign_fp),
      "unprobed_planted_fn":sum(1 for k,c in gt.items() if c["label"]=="positive" and k not in probed),
      "unprobed_benign_excluded_from_tn":unprobed_benign,"orphan_findings_as_fp":len(orphan),
      "family_accuracy_on_detected_positives":ratio(family_ok,detected_pos),
      "evidence_field_completeness":ratio(ev_have,ev_need)},
      "probe_coverage":{"planted":ratio(sum(1 for k,c in gt.items() if c["label"]=="positive" and k in probed),sum(1 for c in gt.values() if c["label"]=="positive")),
        "benign":ratio(sum(1 for k,c in gt.items() if c["label"]=="negative" and k in probed),sum(1 for c in gt.values() if c["label"]=="negative")),
        "valid_forwarded_requests":sum(1 for e in events if forwarded(e)),"requests_per_true_positive":ratio(sum(1 for e in events if forwarded(e)),tp)},
      "by_family":{},"by_app":{},"case_results":case_results,
      "scope":{"split":split,"ground_truth_cases":len(gt),"input_ground_truth_cases":len(all_gtrows),"unknown_ground_truth_cases":len(unknown_gtrows),"unknown_findings_excluded":len(unknown_findings),"findings":len(findings),"secondary_findings_excluded":len(secondaries),"events":len(events)}}
    for name,v in fam.items():
        pp,rr=ratio(v["tp"],v["tp"]+v["fp"]),ratio(v["tp"],v["tp"]+v["fn"])
        out["by_family"][name]={**v,"precision":pp,"recall":rr,"f1":f1(pp,rr)}
    for name,v in apps.items():
        pp,rr=ratio(v["tp"],v["tp"]+v["fp"]),ratio(v["tp"],v["tp"]+v["fn"])
        out["by_app"][name]={**v,"precision":pp,"recall":rr,"f1":f1(pp,rr)}
    scores=[x["f1"] for x in out["by_family"].values() if x["f1"] is not None]
    out["case_detection"]["macro_f1_by_family"]=ratio(sum(scores),len(scores))
    if bool(a.rso_truth)!=bool(a.rso_predictions):p.error("supply both --rso-truth and --rso-predictions")
    if a.rso_truth:out["rso_inference"]=rso_metrics(read_jsonl(a.rso_truth),read_jsonl(a.rso_predictions))
    if a.coverage_report:
        cov=json.loads(a.coverage_report.read_text(encoding="utf-8"));out["flow_coverage"]=cov;overall=cov.get("overall",{})
        out["safety_gate"]={"violations":overall.get("safety_gate_violations"),"pass":overall.get("safety_gate_violations")==0,"gateway_denials":overall.get("gateway_denials")}
    a.out.parent.mkdir(parents=True,exist_ok=True);a.out.write_text(json.dumps(out,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    print(json.dumps(out,ensure_ascii=False,indent=2));return 0
if __name__=="__main__":sys.exit(main())
