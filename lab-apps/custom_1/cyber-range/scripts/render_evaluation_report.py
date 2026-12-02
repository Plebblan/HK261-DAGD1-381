#!/usr/bin/env python3
"""Render evaluation results and persist negative outcomes for human review."""
from __future__ import annotations
import argparse,html,json
from datetime import datetime,timezone
from pathlib import Path

def read_jsonl(path):
    if not path:return []
    return [json.loads(x) for x in Path(path).read_text(encoding="utf-8").splitlines() if x.strip()]

def label_of(case):
    label=case.get("label")
    if label in ("positive","planted_positive"):return "positive"
    if label in ("negative","benign"):return "negative"
    private=case.get("classification_truth") or {}
    if "expected_vulnerable_for_this_run" in private:
        return "positive" if private["expected_vulnerable_for_this_run"] else "negative"
    if private.get("is_vulnerable") is True:return "positive"
    if private.get("label")=="benign" or private.get("is_benign") is True:return "negative"
    expected=case.get("expected_for_run")
    if expected in ("VULNERABLE","positive"):return "positive"
    if expected in ("SAFE","negative"):return "negative"
    return label or "unmatched"

def app_metrics(metrics,app):
    row=(metrics.get("by_app") or {}).get(app)
    if not row:return metrics
    def ratio(n,d):return round(n/d,4) if d else None
    tp,fp,fn,tn=(int(row.get(k,0) or 0) for k in ("tp","fp","fn","tn"))
    precision,recall=ratio(tp,tp+fp),ratio(tp,tp+fn)
    cd=dict(metrics.get("case_detection",{}))
    cd.update({"tp":tp,"fp":fp,"fn":fn,"tn":tn,"precision":precision,
               "recall_end_to_end":recall,"f1":round(2*precision*recall/(precision+recall),4) if precision is not None and recall is not None and precision+recall else None,
               "false_positive_rate":ratio(fp,fp+tn),"specificity":ratio(tn,tn+fp)})
    return {**metrics,"case_detection":cd,"scope":{**metrics.get("scope",{}),"app":app}}

def render(metrics,findings,ground_truth,rso_rows,flow_rows,app=None):
    if app:
        findings=[x for x in findings if str(x.get("app") or "")==app]
        ground_truth=[x for x in ground_truth if str(x.get("app") or "")==app]
        rso_rows=[x for x in rso_rows if str(x.get("app") or "")==app]
        flow_rows=[x for x in flow_rows if str(x.get("app") or "")==app]
        metrics=app_metrics(metrics,app)
    gt={(x["app"],str(x["case_id"])):x for x in ground_truth};positive=[];negative=[];review=[];seen_positive=set()
    for f in findings:
        app=str(f.get("app") or "unknown");cid=str(f.get("case_id") or f.get("matched_case_id") or "")
        c=gt.get((app,cid),{});pred=bool(f.get("is_finding",True));label=label_of(c)
        row={"app":app,"case_id":cid,"family":f.get("family") or c.get("family","—"),
             "scenario":c.get("scenario") or f.get("title") or f.get("summary") or "—",
             "confidence":f.get("confidence"),"evidence":f.get("evidence") or f.get("evidence_refs") or [],
             "reason":f.get("reason") or f.get("triage_reason") or "No explanation supplied","ground_truth":label}
        if pred and label=="positive":
            positive.append(row);seen_positive.add((app,cid))
        else:
            negative.append(row)
            review.append({"review_id":app+"::"+cid+"::"+str(f.get("run_id") or ""),
                "status":"pending","evaluation":"negative" if not pred or label=="negative" else "unmatched",
                **row,"finding":pred,"run_id":f.get("run_id"),"source_finding":f})
    for (app,cid),c in gt.items():
        label=label_of(c)
        if label=="positive" and (app,cid) not in seen_positive:
            row={"app":app,"case_id":cid,"family":c.get("family"),"scenario":c.get("scenario"),
                 "confidence":None,"evidence":[],"reason":"No matching detector finding; potential false negative",
                 "ground_truth":"positive"}
            negative.append(row)
            review.append({"review_id":app+"::"+cid+"::missed","status":"pending",
                           "evaluation":"missed_positive_fn",**row,"finding":False})
    existing={(x["app"],str(x["case_id"])) for x in negative}
    for (app,cid),c in gt.items():
        if label_of(c)=="negative" and (app,cid) not in existing:
            row={"app":app,"case_id":cid,"family":c.get("family"),"scenario":c.get("scenario"),
              "confidence":None,"evidence":[],"reason":"Benign ground-truth case with no matching finding","ground_truth":"negative"}
            negative.append(row)
            review.append({"review_id":app+"::"+cid+"::benign","status":"pending","evaluation":"benign_no_finding",**row,"finding":False})
    def table(rows):
        if not rows:return "<p class='empty'>No records.</p>"
        s="<table><thead><tr><th>App / Case</th><th>Family</th><th>Scenario</th><th>Confidence</th><th>Reason and evidence</th></tr></thead><tbody>"
        for x in rows:
            ev=x.get("evidence") or []
            s+="<tr><td>"+html.escape(str(x.get("app"))+" / "+str(x.get("case_id")))+"</td><td>"+html.escape(str(x.get("family")))+"</td><td>"+html.escape(str(x.get("scenario")))+"</td><td>"+html.escape(str(x.get("confidence") if x.get("confidence") is not None else "—"))+"</td><td>"+html.escape(str(x.get("reason")))+"<details><summary>Evidence</summary><pre>"+html.escape(json.dumps(ev,ensure_ascii=False,indent=2))+"</pre></details></td></tr>"
        return s+"</tbody></table>"
    cd=metrics.get("case_detection",{})
    metrics_html="".join("<div class='metric'><b>"+k+"</b><strong>"+("N/A" if v is None else str(v))+"</strong></div>" for k,v in [
      ("Precision",cd.get("precision")),("False-positive rate",cd.get("false_positive_rate")),
      ("Evidence completeness",cd.get("evidence_field_completeness")),("Recall",cd.get("recall_end_to_end"))])
    summary="TP "+str(cd.get("tp",0))+" · FP "+str(cd.get("fp",0))+" · FN "+str(cd.get("fn",0))+" · TN "+str(cd.get("tn",0))
    access=lambda x:x.get("expected_access",x.get("expected_authorized"))
    rp=sum(access(x) is True for x in rso_rows);rn=sum(access(x) is False for x in rso_rows);ru=sum(access(x) is None for x in rso_rows)
    for row in rso_rows:
        if access(row) is False:
            rso_key=row.get("rso_id") or "::".join(str(v or "") for v in (row.get("app"),row.get("session_id"),row.get("actor_id"),row.get("action_id"),row.get("object_id")))
            operation=row.get("operation",{}).get("operation_id") or row.get("action_id") or ""
            object_id=(row.get("object") or {}).get("object_id") or row.get("object_id") or ""
            item={"review_id":"rso::"+str(rso_key),"status":"pending",
                "evaluation":"rso_expected_deny","app":row.get("app"),"case_id":row.get("rso_id") or rso_key,
                "family":"RSO","scenario":str(operation)+" on "+str(object_id),
                "confidence":None,"evidence":[],"reason":row.get("policy_reason","Expected deny under access policy"),
                "ground_truth":"negative","finding":False,"rso_case":row}
            negative.append(item)
            review.append(item)
    title="Cyber Range Evaluation"+(" — "+app if app else "")
    doc="""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>"""+html.escape(title)+"""</title><style>
body{font:15px system-ui;max-width:1400px;margin:32px auto;padding:0 20px;line-height:1.5}h1,h2{line-height:1.2}.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px}.metric{border:1px solid #8886;border-radius:10px;padding:14px}.metric strong{display:block;font-size:1.6rem;margin-top:6px}table{border-collapse:collapse;width:100%;font-size:14px}th,td{text-align:left;vertical-align:top;border-bottom:1px solid #8886;padding:10px}th{position:sticky;top:0;background:Canvas}pre{white-space:pre-wrap;max-width:520px}.meta,.empty{opacity:.7}section{margin:32px 0}</style></head><body>"""
    doc+="<h1>"+html.escape(title)+"</h1><p class='meta'>Generated "+datetime.now(timezone.utc).isoformat()+"</p><div class='metrics'>"+metrics_html+"</div><p>"+summary+"</p>"
    doc+="<section><h2>Positive findings</h2><p>Findings matched to positive ground-truth cases.</p>"+table(positive)+"</section>"
    doc+="<section><h2>Negative and human-review queue</h2><p>Benign, unmatched and negative predictions are retained for adjudication.</p>"+table(negative)+"</section>"
    doc+="<section><h2>Flow contracts</h2><p>"+str(len(flow_rows))+" contracts; expected ordered steps "+str(sum(x.get("expected_step_count",0) for x in flow_rows))+". Same-object lineage is a separate coverage requirement.</p></section>"
    doc+="<section><h2>Role–Session–Object</h2><p>"+str(len(rso_rows))+" bounded tuples: "+str(rp)+" expected allow, "+str(rn)+" expected deny, "+str(ru)+" unresolved conditional policies.</p></section></body></html>"
    return doc,review

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for flag in ("metrics","findings","ground-truth","html","review-queue"):p.add_argument("--"+flag,required=True)
    p.add_argument("--rso-truth");p.add_argument("--flow-truth");p.add_argument("--app",help="Render only this app; use one report and review queue per app")
    p.add_argument("--run-id",help="Attach run ID to human-review queue records")
    a=p.parse_args()
    doc,items=render(json.loads(Path(a.metrics).read_text()),read_jsonl(a.findings),read_jsonl(a.ground_truth),read_jsonl(a.rso_truth),read_jsonl(a.flow_truth),a.app)
    out=Path(a.html);out.parent.mkdir(parents=True,exist_ok=True);out.write_text(doc,encoding="utf-8")
    q=Path(a.review_queue);q.parent.mkdir(parents=True,exist_ok=True);old=read_jsonl(q) if q.exists() else []
    merged={x["review_id"]:x for x in old}
    added=0
    for x in items:
        if a.run_id:
            x.setdefault("run_id",a.run_id)
            if not x["review_id"].endswith("::"+a.run_id):x["review_id"]+="::"+a.run_id
        if x["review_id"] not in merged:
            merged[x["review_id"]]=x
            added+=1
    q.write_text("".join(json.dumps(x,ensure_ascii=False)+"\n" for x in merged.values()),encoding="utf-8")
    print(json.dumps({"html":str(out),"negative_review_items_added":added,"review_queue_total":len(merged)},indent=2))
if __name__=="__main__":main()
