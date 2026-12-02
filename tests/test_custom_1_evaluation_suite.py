import importlib.util
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
p=ROOT/"lab-apps/custom_1/cyber-range/scripts/build_evaluation_suite.py"
spec=importlib.util.spec_from_file_location("eval_suite",p);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

def test_session_to_rso_negative_tuple():
    model={"actors":[{"App":"a","ID":"alice","Role":"Member","TenantID":"t1"}],
           "actions":[{"App":"a","id":"read_doc","method":"GET","path":"/docs/{id}","resource_type":"document"}]}
    objects={"objects":[{"App":"a","ID":"d1","ResourceType":"document","OwnerID":"bob","TenantID":"t1","State":"draft"}]}
    policy={"apps":{"a":{"rules":[{"op":"GET /docs/{id}","allow":[{"role":"Member","relation":"owner"}],"deny":[{"role":"Member","relation":"same_tenant_non_owner"}]}]}}}
    rows,skipped=m.build_rso_suite([{"app":"a","session_id":"runtime-s1","actor_id":"alice","active":True}],model,objects,policy)
    assert len(rows)==1 and rows[0]["role"]=="Member" and rows[0]["session_id"]=="runtime-s1"
    assert rows[0]["expected_access"] is False and rows[0]["classification"]=="negative"

def test_inactive_session_excluded():
    model={"actors":[{"App":"a","ID":"alice","Role":"Member","TenantID":"t1"}],"actions":[]}
    rows,skipped=m.build_rso_suite([{"app":"a","session_id":"s","actor_id":"alice","active":False}],model,{"objects":[]},{"apps":{}})
    assert rows==[] and skipped["inactive_session"]==1

def test_flow_contract_keeps_order_transition_and_invariant():
    wf={"workflows":[{"App":"a","ID":"w","Steps":[{"Action":"pay","Precondition":{"State":["draft"]},"Postcondition":{"State":"paid"}}]}]}
    graph={"apps":{"a":{"entities":{"order":{"workflow":"w","transitions":[{"id":"E1","workflow_action":"pay"}],"invariants":[{"id":"I1"}]}}}}}
    row=m.build_flow_suite(wf,graph)[0]
    assert row["steps"][0]["step_index"]==0 and row["steps"][0]["transition_id"]=="E1"
    assert row["invariants"][0]["id"]=="I1"
