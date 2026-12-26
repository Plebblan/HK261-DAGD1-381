"""Nested paths as their own types, and ids in queries and bodies linked to a type."""

from types import SimpleNamespace

import pytest

from src.inventory.rules import ResourceDecl
from src.planting.targets import select_targets
from src.spec.analyzer.deps import build_dependency_graph
from src.spec.analyzer.resources import build_resources
from src.spec.loader import NormalizedOperation, NormalizedSpec


def _spec(*rows):
    """A spec from ``(operation_id, "METHOD /path")`` rows; a third item is a dict of body properties, a fourth of reply ones."""
    def media(props):
        return {"application/json": {"schema": {"type": "object", "properties": props}}}

    operations = []
    for operation_id, call, *rest in rows:
        method, route = call.split()
        body = {"content": media(rest[0])} if rest and rest[0] else None
        reply = {"200": {"application/json": {"type": "object", "properties": rest[1]}}} if len(rest) > 1 else {}
        operations.append(NormalizedOperation(operation_id, method, route, request_body=body, response_schemas=reply))
    return NormalizedSpec("fixture", "3.0.3", {}, (), ({"bearer": []},), {}, {}, tuple(operations))


TICKETS = (("add_ticket", "POST /tickets"), ("list_tickets", "GET /tickets"), ("get_ticket", "GET /tickets/{ticket_id}"))
COMMENTS = (("add_comment", "POST /tickets/{ticket_id}/comments"), ("list_comments", "GET /tickets/{ticket_id}/comments"))


def _inventory(*decls, tenant=None):
    return SimpleNamespace(resources={d.name: d for d in decls}, actors={"alice": SimpleNamespace(tenant=tenant)})


# ------------------------------------------------------------------ nested types

def test_a_nested_path_that_is_created_and_listed_is_a_type_with_a_parent():
    result = build_resources(_spec(*TICKETS, *COMMENTS))

    comments = result["types"]["comments"]
    assert (comments["parent"], comments["parent_param"], comments["creates"]) == ("tickets", "ticket_id", ["add_comment"])
    assert comments["snapshot_pair"] == {"item_get": None, "collection_get": "list_comments"}
    listed = result["operations"]["list_comments"]
    assert (listed["type"], listed["kind"], listed["item_param"]) == ("tickets", "action_read", "ticket_id")


def test_a_deeper_path_with_the_childs_id_is_enough():
    result = build_resources(_spec(*TICKETS, ("add_comment", "POST /tickets/{ticket_id}/comments"),
                                   ("get_comment", "GET /tickets/{ticket_id}/comments/{comment_id}")))

    assert result["types"]["comments"]["parent"] == "tickets"
    assert result["operations"]["get_comment"]["type"] == "comments"
    assert result["operations"]["add_comment"]["kind"] == "create"


def test_actions_and_single_method_paths_stay_on_the_parent():
    result = build_resources(_spec(*TICKETS, ("pay", "POST /tickets/{ticket_id}/pay"), ("history", "GET /tickets/{ticket_id}/history")))

    assert set(result["types"]) == {"tickets"}
    assert result["operations"]["pay"]["kind"] == "action"


def test_the_tester_can_declare_a_nested_path_as_a_type():
    spec = _spec(*TICKETS, ("add_comment", "POST /tickets/{ticket_id}/comment"), ("pay", "POST /tickets/{ticket_id}/pay"))
    result = build_resources(spec, inventory=_inventory(
        ResourceDecl("comment", ("comment_id",), operations=("add_comment",)),
        ResourceDecl("ticket", ("ticket_id",), operations=("get_ticket", "pay"))))

    assert (result["types"]["comment"]["creates"], result["types"]["comment"]["parent"]) == (["add_comment"], "ticket")
    assert result["operations"]["pay"]["kind"] == "action"


def test_a_nested_type_does_not_rename_a_type_that_already_has_the_name():
    result = build_resources(_spec(*TICKETS, *COMMENTS, ("edit_comment", "PUT /comments/{comment_id}")))

    assert result["operations"]["edit_comment"]["type"] == "comments"
    assert result["operations"]["add_comment"]["type"] == "tickets-comments"


@pytest.mark.parametrize(("tenant", "kind", "parent"), [("acme", "collection_read", None), (None, "action_read", "accounts")])
def test_a_tenant_parameter_is_a_scope_only_when_actors_have_tenants(tenant, kind, parent):
    spec = _spec(("add_account", "POST /accounts"), ("get_account", "GET /accounts/{account_id}"),
                 ("add_entry", "POST /accounts/{account_id}/entries"), ("list_entries", "GET /accounts/{account_id}/entries"))
    result = build_resources(spec, inventory=_inventory(tenant=tenant))

    assert result["operations"]["list_entries"]["kind"] == kind
    assert result["types"]["entries"]["parent"] == parent


def test_targets_come_after_their_parent_and_carry_the_chain():
    spec = _spec(*TICKETS, *COMMENTS, ("add_like", "POST /tickets/{ticket_id}/comments/{comment_id}/likes"),
                 ("list_likes", "GET /tickets/{ticket_id}/comments/{comment_id}/likes"))
    resources = build_resources(spec)
    operations = [{"operation_id": op} for op in resources["operations"]]

    targets, skipped = select_targets(resources, operations)
    assert [(t.resource, t.parent, t.chain) for t in targets] == [
        ("tickets", None, ()), ("comments", "tickets", ("add_ticket",)), ("likes", "comments", ("add_ticket", "add_comment"))]
    assert skipped == []

    targets, skipped = select_targets(resources, operations, excluded=["add_ticket"])
    assert targets == []
    assert {s.resource: s.reason for s in skipped} == {"tickets": "excluded", "comments": "needs_producer", "likes": "needs_producer"}


# ------------------------------------------------------------------ ids in queries and bodies

TEXT = {"type": "string"}
SHOP = (("add_product", "POST /products"), ("get_product", "GET /products/{id}", None, {"id": TEXT}),
        ("get_user", "GET /users/{user_id}", None, {"id": TEXT}))


def _refs(result, operation_id):
    return {r["path"]: (r["type"], r["basis"]) for r in result["operations"][operation_id]["id_refs"]}


def test_a_named_id_links_to_the_type_it_names_in_any_spelling():
    spec = _spec(*SHOP, ("add_order", "POST /orders", {"product_id": TEXT, "ProductID": TEXT, "productId": TEXT, "id": TEXT, "title": TEXT}))

    assert _refs(build_resources(spec), "add_order") == {name: ("products", "name") for name in ("product_id", "ProductID", "productId")}


def test_an_action_path_does_not_compete_with_the_type_it_names():
    spec = _spec(("add_order", "POST /orders"), ("get_order", "GET /orders/{order_id}"), ("return_order", "POST /orders/return_order", {"order_id": TEXT}))

    assert _refs(build_resources(spec), "return_order") == {"order_id": ("orders", "name")}


def test_an_id_that_names_no_type_or_several_is_reported_and_not_linked():
    spec = _spec(*SHOP, ("get_a", "GET /shop/items/{id}"), ("get_b", "GET /store/items/{id}"), ("edit", "PUT /carts/{cart_id}", {"assignee_id": TEXT, "item_id": TEXT}))
    result = build_resources(spec)

    assert _refs(result, "edit") == {}
    assert {u["name"]: (u["reason"], len(u["candidates"])) for u in result["unlinked_ids"]} == {
        "assignee_id": ("no_type", 0), "item_id": ("several_types", 2)}


def test_other_names_are_linked_by_the_inventory_or_by_a_value_seen_in_the_har():
    spec = _spec(*SHOP, ("assign", "POST /tasks", {"assignee_id": TEXT}))
    declared = build_resources(spec, inventory=_inventory(ResourceDecl("user", ("user_id", "assignee_id"))))
    assert _refs(declared, "assign") == {"assignee_id": ("users", "inventory")}

    events = [{"origin": "import", "actor": "a", "operation_id": "get_user", "ts": "1", "response_redacted": {"id": "u-100"}},
              {"origin": "import", "actor": "a", "operation_id": "assign", "ts": "2", "request_redacted": {"body": {"assignee_id": "u-100"}}}]
    seen = build_resources(spec, events, edges=build_dependency_graph(spec, events))
    assert _refs(seen, "assign") == {"assignee_id": ("users", "har_observed")}


def test_a_bare_id_is_matched_by_name_only_on_the_same_collection():
    spec = _spec(("get_product", "GET /products/{id}", None, {"id": TEXT}), ("edit_product", "PUT /products/{key}", {"id": TEXT}),
                 ("edit_user", "PUT /users/{key}", {"id": TEXT}))

    assert [(e.producer_op, e.consumer_op) for e in build_dependency_graph(spec)] == [("get_product", "edit_product")]
