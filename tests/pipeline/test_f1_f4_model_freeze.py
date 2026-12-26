"""Pipeline handoff test for the F1/F4 policy inputs frozen at S6."""

import json

from src.pipeline import PipelineRunner, RunContext
from src.store import Store


INVENTORY = """\
schema_version: "1.0.0"
target_id: slice
roles: [{name: member}]
tenants: [acme, globex]
actors:
  - label: alice
    role: member
    tenant: acme
    identifiers: {user_id: u-1}
    sessions: [{session_id: alice-1, credential: env:ALICE_PW}]
  - label: gina
    role: member
    tenant: globex
    identifiers: {user_id: u-3}
    sessions: [{session_id: gina-1, credential: env:GINA_PW}]
business_rules:
  role_operations:
    - role: member
      exhaustive: false
      operations: [get_ticket]
"""


def test_pipeline_freezes_f1_ownership_and_f4_tenant_expectations(tmp_path):
    run_dir = tmp_path / "runs" / "slice" / "r-f1-f4"
    artifacts = run_dir / "artifacts"
    plant = artifacts / "infer"
    plant.mkdir(parents=True)
    inventory = tmp_path / "slice" / "inventory.yaml"   # the folder must be named after target_id
    inventory.parent.mkdir()
    inventory.write_text(INVENTORY, encoding="utf-8")
    (artifacts / "resources.json").write_text(json.dumps({
        "types": {"ticket": {"creates": ["create_ticket"], "item_reads": ["get_ticket"],
                              "collection_reads": ["list_tickets"],
                              "snapshot_pair": {"item_get": "get_ticket", "collection_get": "list_tickets"}}},
        "operations": {
            "get_ticket": {"kind": "item_read", "type": "ticket", "method": "GET",
                            "route_template": "/tickets/{ticket_id}", "secured": True},
            "list_tickets": {"kind": "collection_read", "type": "ticket", "method": "GET",
                              "route_template": "/tickets", "secured": True},
            "create_ticket": {"kind": "create", "type": "ticket", "method": "POST",
                              "route_template": "/tickets", "secured": True},
        }, "identity_reads": [], "unmapped": [],
    }), encoding="utf-8")
    observations = [
        {"resource": "ticket", "object_id": "t-acme", "create_op": "create_ticket",
         "producing_event_id": "e-create-acme", "creator_actor": "alice", "creator_session": "alice-1",
         "creator_role": "member", "creator_tenant": "acme", "run_tag": "run-alice-1",
         "owner_field": "owner_id", "owner_value_hash": "h1", "tenant_field": "tenant_id",
         "tenant_path_param": None, "instance_tenant": "acme", "entry_keys": ["id", "owner_id", "tenant_id"],
         "leaf_hashes": {}, "readback_event_ids": ["e-list-acme"]},
        {"resource": "ticket", "object_id": "t-globex", "create_op": "create_ticket",
         "producing_event_id": "e-create-globex", "creator_actor": "gina", "creator_session": "gina-1",
         "creator_role": "member", "creator_tenant": "globex", "run_tag": "run-gina-1",
         "owner_field": "owner_id", "owner_value_hash": "h3", "tenant_field": "tenant_id",
         "tenant_path_param": None, "instance_tenant": "globex", "entry_keys": ["id", "owner_id", "tenant_id"],
         "leaf_hashes": {}, "readback_event_ids": ["e-list-globex"]},
    ]
    (plant / "planted.jsonl").write_text("".join(json.dumps(row) + "\n" for row in observations), encoding="utf-8")

    store = Store(tmp_path / "store.db")
    try:
        ctx = RunContext(
            run_id="r-f1-f4", target_id="slice", run_dir=run_dir,
            config={"budgets": {"rate_per_second": 100}}, allowlist={"allowlist_hash": "allow-hash"},
            store=store, seed_id="seed-a", hashes={"config": "config-hash"},
            runs_root=tmp_path / "runs", inputs={"inventory": inventory},
        )

        outcome = PipelineRunner(ctx).run(from_stage="assemble_freeze", to_stage="assemble_freeze")

        assert outcome.status == "ok"
        model = json.loads((artifacts / "model" / "model_v1.json").read_text(encoding="utf-8"))
        access = model["access_policy"]
        assert access["operation_permissions"]["member|acme"]["get_ticket"]["value"] == "allow"
        assert access["operation_permissions"]["member|globex"]["get_ticket"]["value"] == "allow"
        assert access["object_bindings"]["ticket"]["user"]["value"] is True
        assert access["object_bindings"]["ticket"]["tenant"]["value"] is True
        assert access["ownership_rules"]["ticket"]["tier"] == "strong"
        assert store.get_model(model_name=ctx.run_id, version="model_v1") is not None
    finally:
        store.close()

