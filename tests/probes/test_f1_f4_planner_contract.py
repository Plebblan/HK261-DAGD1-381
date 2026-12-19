"""Contract tests for the planned F1/F4 intent planner (architecture §10.3)."""

from importlib import import_module
from types import SimpleNamespace


def _model():
    return {
        "actors": {
            "alice": {"role": "member", "tenant": "acme", "context": "member|acme"},
            "bob": {"role": "member", "tenant": "acme", "context": "member|acme"},
            "gina": {"role": "member", "tenant": "globex", "context": "member|globex"},
        },
        "resources": {
            "types": {"ticket": {"item_reads": ["get_ticket"], "item_writes": [], "item_deletes": []}},
            "operations": {"get_ticket": {"kind": "item_read", "type": "ticket", "method": "GET",
                                           "route_template": "/tickets/{ticket_id}", "item_param": "ticket_id"}},
        },
        "access_policy": {
            "operation_permissions": {
                "member|acme": {"get_ticket": {"value": "allow"}},
                "member|globex": {"get_ticket": {"value": "allow"}},
            },
            "object_bindings": {"ticket": {
                "user": {"value": True, "tier": "strong"},
                "tenant": {"value": True},
            }},
            "ownership_rules": {"ticket": {"value": {"owner_field": "owner_id", "tenant_field": "tenant_id"}}},
        },
    }


def test_enumerates_same_tenant_f1_and_cross_tenant_f4_intents_deterministically():
    planner = import_module("src.probes.planner")
    inventory = SimpleNamespace(actors={
        actor: SimpleNamespace(role=info["role"], tenant=info["tenant"], sessions=())
        for actor, info in _model()["actors"].items()
    })
    recipes = {"ticket": {"resource": "ticket", "create_op": "create_ticket", "chain": [],
                          "collection_get": "list_tickets", "item_get": "get_ticket", "id_param": "ticket_id"}}

    first = planner.enumerate_intents(_model(), recipes, inventory, [])
    second = planner.enumerate_intents(_model(), recipes, inventory, [])
    observed = {(intent.template, intent.owner_actor, intent.test_actor, intent.operation_id) for intent in first}

    assert ("F1.non_owner_same_tenant", "alice", "bob", "get_ticket") in observed
    assert ("F4.cross_tenant_read", "gina", "alice", "get_ticket") in observed
    assert first == second
    assert planner.order(first) == planner.order(second)

