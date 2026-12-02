#!/usr/bin/env python3
"""Render evaluation results and persist negative outcomes for human review."""
from __future__ import annotations
import argparse,html,json
from datetime import datetime,timezone
from pathlib import Path

def read_jsonl(path):
    if not path:return []
    return [json.loads(x) for x in Path(path).read_text(encoding="utf-8").splitlines() if x.strip()]

def render(metrics,findings,ground_truth,rso_rows,flow_rows):
    gt={(x["app"],str(x["case_id"])):x for x in ground_truth};positive=[];negative=[];review=[];seen_positive=set()
    for f in findings:
        app=str(f.get("app") or "unknown");cid=str(f.get("case_id") or f.get("matched_case_id") or "")
        c=gt.get((app,cid),{});pred=bool(f.get("is_finding",True))
        row={"app":app,"case_id":cid,"family":f.get("family") or c.get("family","—"),
             "scenario":c.get("scenario") or f.get("title") or f.get("summary") or "—",
             "confidence":f.get("confidence"),"evidence":f.get("evidence") or f.get("evidence_refs") or [],
             "reason":f.get("reason") or f.get("triage_reason") or "No explanation supplied","ground_truth":c.get("label","unmatched")}
        if pred and c.get("label")=="positive":
            positive.append(row);seen_positive.add((app,cid))
        else:
            negative.append(row)
            review.append({"review_id":app+"::"+cid+"::"+str(f.get("run_id") or ""),
                "status":"pending","evaluation":"negative" if not pred or c.get("label")=="negative" else "unmatched",
                **row,"finding":pred,"run_id":f.get("run_id"),"source_finding":f})
    for (app,cid),c in gt.items():
        if c.get("label")=="positive" and (app,cid) not in seen_positive:
            row={"app":app,"case_id":cid,"family":c.get("family"),"scenario":c.get("scenario"),
                 "confidence":None,"evidence":[],"reason":"No matching detector finding; potential false negative",
                 "ground_truth":"positive"}
            negative.append(row)
            review.append({"review_id":app+"::"+cid+"::missed","status":"pending",
                           "evaluation":"missed_positive_fn",**row,"finding":False})
    existing={(x["app"],str(x["case_id"])) for x in negative}
    for (app,cid),c in gt.items():
        if c.get("label")=="negative" and (app,cid) not in existing:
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
    rp=sum(x.get("expected_access") is True for x in rso_rows);rn=sum(x.get("expected_access") is False for x in rso_rows);ru=sum(x.get("expected_access") is None for x in rso_rows)
    for row in rso_rows:
        if row.get("expected_access") is False:
            review.append({"review_id":"rso::"+str(row.get("rso_id")),"status":"pending",
                "evaluation":"rso_expected_deny","app":row.get("app"),"case_id":row.get("rso_id"),
                "family":"RSO","scenario":row.get("operation",{}).get("operation_id","")+" on "+row.get("object",{}).get("object_id",""),
                "confidence":None,"evidence":[],"reason":row.get("policy_reason","Expected deny under access policy"),
                "ground_truth":"negative","finding":False,"rso_case":row})
    doc="""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Cyber Range Evaluation</title><style>
body{font:15px system-ui;max-width:1400px;margin:32px auto;padding:0 20px;line-height:1.5}h1,h2{line-height:1.2}.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px}.metric{border:1px solid #8886;border-radius:10px;padding:14px}.metric strong{display:block;font-size:1.6rem;margin-top:6px}table{border-collapse:collapse;width:100%;font-size:14px}th,td{text-align:left;vertical-align:top;border-bottom:1px solid #8886;padding:10px}th{position:sticky;top:0;background:Canvas}pre{white-space:pre-wrap;max-width:520px}.meta,.empty{opacity:.7}section{margin:32px 0}</style></head><body>"""
    doc+="<h1>Cyber Range Evaluation Report</h1><p class='meta'>Generated "+datetime.now(timezone.utc).isoformat()+"</p><div class='metrics'>"+metrics_html+"</div><p>"+summary+"</p>"
    doc+="<section><h2>Positive findings</h2><p>Findings matched to positive ground-truth cases.</p>"+table(positive)+"</section>"
    doc+="<section><h2>Negative and human-review queue</h2><p>Benign, unmatched and negative predictions are retained for adjudication.</p>"+table(negative)+"</section>"
    doc+="<section><h2>Flow contracts</h2><p>"+str(len(flow_rows))+" contracts; expected ordered steps "+str(sum(x.get("expected_step_count",0) for x in flow_rows))+". Same-object lineage is a separate coverage requirement.</p></section>"
    doc+="<section><h2>Role–Session–Object</h2><p>"+str(len(rso_rows))+" bounded tuples: "+str(rp)+" expected allow, "+str(rn)+" expected deny, "+str(ru)+" unresolved conditional policies.</p></section></body></html>"
    return doc,review

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for flag in ("metrics","findings","ground-truth","html","review-queue"):p.add_argument("--"+flag,required=True)
    p.add_argument("--rso-truth");p.add_argument("--flow-truth");a=p.parse_args()
    doc,items=render(json.loads(Path(a.metrics).read_text()),read_jsonl(a.findings),read_jsonl(a.ground_truth),read_jsonl(a.rso_truth),read_jsonl(a.flow_truth))
    out=Path(a.html);out.parent.mkdir(parents=True,exist_ok=True);out.write_text(doc,encoding="utf-8")
    q=Path(a.review_queue);q.parent.mkdir(parents=True,exist_ok=True);old=read_jsonl(q) if q.exists() else []
    merged={x["review_id"]:x for x in old}
    for x in items:merged.setdefault(x["review_id"],x)
    q.write_text("".join(json.dumps(x,ensure_ascii=False)+"\n" for x in merged.values()),encoding="utf-8")
    print(json.dumps({"html":str(out),"negative_review_items_added":len(items),"review_queue_total":len(merged)},indent=2))
if __name__=="__main__":main()
