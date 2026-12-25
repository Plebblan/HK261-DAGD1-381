"""F1 ownership and F4 tenant expectations assembled into the frozen model."""

from types import SimpleNamespace

from src.inventory.rules import BusinessRules, ObjectBinding, RoleOperations
from src.model.assemble import build_actors, build_bindings, build_permissions


def _actors():
    return {
        "alice": {"role": "member", "tenant": "acme", "context": "member|acme"},
        "bob": {"role": "member", "tenant": "acme", "context": "member|acme"},
        "gina": {"role": "member", "tenant": "globex", "context": "member|globex"},
        "anonymous": {"role": None, "tenant": None, "context": "anonymous"},
    }


def _observations():
    return [
        {"resource": "ticket", "object_id": "t-acme", "creator_actor": "alice", "creator_session": "alice-1",
         "creator_tenant": "acme", "instance_tenant": "acme", "tenant_field": "tenant_id",
         "tenant_path_param": None, "owner_field": "owner_id", "leaf_hashes": {}, "producing_event_id": "e-create-a"},
        {"resource": "ticket", "object_id": "t-globex", "creator_actor": "gina", "creator_session": "gina-1",
         "creator_tenant": "globex", "instance_tenant": "globex", "tenant_field": "tenant_id",
         "tenant_path_param": None, "owner_field": "owner_id", "leaf_hashes": {}, "producing_event_id": "e-create-g"},
    ]


def test_actor_contexts_preserve_role_and_tenant_for_f1_f4_pairing():
    inventory = SimpleNamespace(actors={
        "alice": SimpleNamespace(role="member", tenant="acme", sessions=[SimpleNamespace(session_id="alice-1")]),
        "gina": SimpleNamespace(role="member", tenant="globex", sessions=[SimpleNamespace(session_id="gina-1")]),
        "anonymous": SimpleNamespace(role=None, tenant=None, sessions=[]),
    })

    actors = build_actors(inventory)

    assert actors["alice"]["context"] == "member|acme"
    assert actors["gina"]["context"] == "member|globex"
    assert actors["anonymous"]["context"] == "anonymous"
    assert actors["alice"]["sessions"] == ["alice-1"]


def test_two_owned_instances_confirm_strong_user_and_tenant_bindings():
    bindings, ownership, conflicts = build_bindings(_observations(), [], None, _actors())

    ticket = bindings["ticket"]
    assert ticket["user"]["value"] is True
    assert ticket["user"]["tier"] == "strong"
    assert ticket["tenant"]["value"] is True
    assert ownership["ticket"]["value"] == {"owner_field": "owner_id", "tenant_field": "tenant_id",
                                             "tenant_path_param": None}
    assert conflicts == []


def test_missing_tenant_observation_stays_unknown_instead_of_claiming_f4():
    observations = _observations()[:1]
    observations[0]["instance_tenant"] = None
    observations[0]["tenant_field"] = None

    bindings, _, _ = build_bindings(observations, [], None, _actors())

    assert bindings["ticket"]["tenant"]["value"] == "unknown"


def test_declared_tenant_binding_wins_over_runtime_inference():
    rules = BusinessRules(object_bindings=(ObjectBinding("ticket", "tenant", tenant_field="tenant_id"),))

    bindings, _, conflicts = build_bindings(_observations(), [], rules, _actors())

    assert bindings["ticket"]["user"]["value"] is False
    assert bindings["ticket"]["user"]["source"] == "inventory"
    assert bindings["ticket"]["tenant"]["value"] is True
    assert any(c["field"] == "user" and c["used"] == "declared" for c in conflicts)


def test_declared_user_binding_leaves_the_tenant_flag_inferred():
    rules = BusinessRules(object_bindings=(ObjectBinding("ticket", "user", owner_field="owner_id"),))

    bindings, _, conflicts = build_bindings(_observations(), [], rules, _actors())
    assert bindings["ticket"]["user"]["source"] == "inventory"
    assert bindings["ticket"]["tenant"]["value"] is True
    assert bindings["ticket"]["tenant"]["source"] == "inferred_runtime"
    assert conflicts == []

    unobserved, _, _ = build_bindings([], [], rules, _actors())
    assert unobserved["ticket"]["tenant"]["value"] == "unknown"


def test_declared_public_binding_is_still_not_tenant_bound():
    rules = BusinessRules(object_bindings=(ObjectBinding("ticket", "public"),))

    bindings, _, _ = build_bindings(_observations(), [], rules, _actors())

    assert bindings["ticket"]["tenant"]["value"] is False
    assert bindings["ticket"]["tenant"]["source"] == "inventory"


def test_value_constant_per_creator_is_only_weak_ownership():
    observations = []
    for index, base in enumerate(_observations() * 2):
        observations.append({**base, "object_id": f"t-{index}", "owner_field": None,
                             "leaf_hashes": {"tenant_id": base["creator_tenant"], "id": str(index)}})

    bindings, ownership, _ = build_bindings(observations, [], None, _actors())

    assert bindings["ticket"]["user"]["rule"] == "constant_per_creator"
    assert bindings["ticket"]["user"]["tier"] == "weak"
    assert ownership["ticket"]["tier"] == "weak"


def test_permissions_distinguish_allow_deny_and_unknown_without_inventing_denies():
    actors = _actors()
    operations = {
        "get_ticket": {"method": "GET", "route_template": "/tickets/{ticket_id}", "secured": True},
        "admin_action": {"method": "POST", "route_template": "/admin/action", "secured": True},
        "public_list": {"method": "GET", "route_template": "/public", "secured": False},
    }
    business_rules = BusinessRules(role_operations=(
        RoleOperations("member", exhaustive=True, operations=("get_ticket",)),
    ))

    permissions = build_permissions(actors, operations, business_rules, [])

    assert permissions["member|acme"]["get_ticket"]["value"] == "allow"
    assert permissions["member|acme"]["admin_action"]["value"] == "deny"
    assert permissions["member|acme"]["admin_action"]["source"] == "inventory"
    assert permissions["anonymous"]["get_ticket"]["value"] == "deny"
    assert permissions["anonymous"]["public_list"]["value"] == "allow"

    unknown_rules = BusinessRules(role_operations=(RoleOperations("member", exhaustive=False),))
    unknown = build_permissions(actors, operations, unknown_rules, [])
    assert unknown["member|acme"]["admin_action"]["value"] == "unknown"

