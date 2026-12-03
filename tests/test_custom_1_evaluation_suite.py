import importlib.util
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
SCRIPT=ROOT/"lab-apps/custom_1/cyber-range/scripts/build_evaluation_suite.py"
spec=importlib.util.spec_from_file_location("eval_suite",SCRIPT)
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

def test_session_builds_role_session_object_negative_case():
    model={"actors":[{"App":"a","ID":"alice","Role":"Member","TenantID":"t1"}],
           "actions":[{"App":"a","id":"read_doc","method":"GET","path":"/docs/{id}","resource_type":"document"}]}
    objects={"objects":[{"App":"a","ID":"d1","ResourceType":"document","OwnerID":"bob","TenantID":"t1","State":"draft"}]}
    policy={"apps":{"a":{"rules":[{"op":"GET /docs/{id}","allow":[{"role":"Member","relation":"owner"}],
                                      "deny":[{"role":"Member","relation":"same_tenant_non_owner"}]}]}}}
    rows,_=m.build_rso_suite([{"app":"a","session_id":"runtime-s1","actor_id":"alice","active":True}],model,objects,policy)
    assert len(rows)==1
    assert rows[0]["role"]=="Member" and rows[0]["session_id"]=="runtime-s1"
    assert rows[0]["expected_access"] is False

def test_self_relation_is_owner():
    model={"actors":[{"App":"a","ID":"alice","Role":"Member","TenantID":"t1"}],
           "actions":[{"App":"a","id":"me","method":"GET","path":"/users/{id}","resource_type":"user"}]}
    objects={"objects":[{"App":"a","ID":"alice","ResourceType":"user","OwnerID":"alice","TenantID":"t1"}]}
    policy={"apps":{"a":{"rules":[{"op":"GET /users/{id}","allow":[{"role":"Member","relation":"self"}]}]}}}
    rows,_=m.build_rso_suite([{"app":"a","session_id":"s","actor_id":"alice"}],model,objects,policy)
    assert rows[0]["expected_access"] is True

def test_dynamic_guard_is_unresolved():
    model={"actors":[{"App":"a","ID":"alice","Role":"Member","TenantID":"t1"}],
           "actions":[{"App":"a","id":"doc","method":"GET","path":"/docs/{id}","resource_type":"document"}]}
    objects={"objects":[{"App":"a","ID":"d1","ResourceType":"document","OwnerID":"bob","TenantID":"t1"}]}
    policy={"apps":{"a":{"rules":[{"op":"GET /docs/{id}","allow":[{"role":"Member","relation":"same_tenant_non_owner","when":"visibility=tenant"}]}]}}}
    rows,_=m.build_rso_suite([{"app":"a","session_id":"s","actor_id":"alice"}],model,objects,policy)
    assert rows[0]["expected_access"] is None

def test_inactive_session_is_excluded():
    model={"actors":[{"App":"a","ID":"alice","Role":"Member","TenantID":"t1"}],"actions":[]}
    rows,skipped=m.build_rso_suite([{"app":"a","session_id":"s","actor_id":"alice","active":False}],model,{"objects":[]},{"apps":{}})
    assert rows==[] and skipped["inactive_session"]==1

def test_flow_contract_preserves_order_and_transition():
    workflows={"workflows":[{"App":"a","ID":"w","Steps":[{"Action":"pay","Precondition":{"State":["draft"]},"Postcondition":{"State":"paid"}}]}]}
    graph={"apps":{"a":{"entities":{"order":{"workflow":"w","transitions":[{"id":"E1","workflow_action":"pay"}],"invariants":[{"id":"I1"}]}}}}}
    row=m.build_flow_suite(workflows,graph)[0]
    assert row["steps"][0]["step_index"]==0
    assert row["steps"][0]["transition_id"]=="E1"
    assert row["invariants"][0]["id"]=="I1"
