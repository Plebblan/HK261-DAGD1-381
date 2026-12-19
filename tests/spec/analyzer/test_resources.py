"""Resource-map tests for the F1/F4 read and ownership pipeline."""

from types import SimpleNamespace

from src.inventory.rules import ResourceDecl
from src.spec.analyzer.resources import build_resources, classify_kind
from src.spec.loader import NormalizedOperation, NormalizedSpec


def _spec():
    operations = (
        NormalizedOperation("create_ticket", "POST", "/tickets"),
        NormalizedOperation("list_tickets", "GET", "/tickets"),
        NormalizedOperation(
            "get_ticket", "GET", "/tickets/{ticket_id}",
            response_schemas={"200": {"application/json": {
                "type": "object",
                "properties": {"id": {"type": "string"}, "tenant_id": {"type": "string"}},
            }}},
        ),
        NormalizedOperation("get_me", "GET", "/users/me"),
        NormalizedOperation("unmapped_action", "POST", "/"),
    )
    return NormalizedSpec("fixture", "3.0.3", {}, (), ({"bearer": []},), {}, {}, operations)


def test_classifies_collection_item_and_action_operations():
    assert classify_kind("POST", "/tickets") == ("create", "/tickets", None)
    assert classify_kind("GET", "/tickets/{ticket_id}") == ("item_read", "/tickets", "ticket_id")
    assert classify_kind("POST", "/tickets/{ticket_id}/close") == ("action", "/tickets", "ticket_id")


def test_builds_snapshot_pair_and_keeps_unmapped_operations_explicit():
    inventory = SimpleNamespace(resources={
        "ticket": ResourceDecl("ticket", ("ticket_id",), operations=("create_ticket", "list_tickets", "get_ticket"))
    })

    result = build_resources(_spec(), inventory=inventory)

    ticket = result["types"]["ticket"]
    assert ticket["creates"] == ["create_ticket"]
    assert ticket["snapshot_pair"] == {"item_get": "get_ticket", "collection_get": "list_tickets"}
    assert ticket["fields"] == ["id", "tenant_id"]
    assert result["operations"]["get_ticket"]["source"] == "inventory"
    assert result["operations"]["get_ticket"]["tenant_path_params"] == []
    assert "unmapped_action" in result["unmapped"]
    assert result["identity_reads"] == ["get_me"]

