"""F1/F4 planting target discovery and evidence extraction."""

import pytest

from src.planting.targets import (
    find_entry,
    list_entries,
    locate,
    object_id,
    owner_field,
    owner_fields,
    select_targets,
    tenant_field,
)


def _resources(*, collection_get="list_tickets", item_get="get_ticket", path_params=(), tenant_path_params=()):
    operations = {
        "create_ticket": {
            "method": "POST", "route_template": "/tickets", "path_params": list(path_params),
            "tenant_path_params": list(tenant_path_params),
        },
        "list_tickets": {"method": "GET", "route_template": "/tickets", "path_params": [], "tenant_path_params": []},
        "get_ticket": {"method": "GET", "route_template": "/tickets/{ticket_id}",
                        "path_params": ["ticket_id"], "tenant_path_params": [], "item_param": "ticket_id"},
    }
    return {
        "operations": operations,
        "types": {"ticket": {"creates": ["create_ticket"], "snapshot_pair": {
            "collection_get": collection_get, "item_get": item_get,
        }}},
    }


def test_selects_observable_business_create_with_snapshot_reads():
    targets, skipped = select_targets(_resources(), [{"operation_id": "create_ticket", "op_class": "business"}],
                                     har_ops=["create_ticket"])

    assert skipped == []
    assert len(targets) == 1
    assert (targets[0].resource, targets[0].create_op, targets[0].collection_get) == (
        "ticket", "create_ticket", "list_tickets",
    )
    assert targets[0].item_get == "get_ticket"
    assert targets[0].id_param == "ticket_id"
    assert targets[0].source == "har_template"


def test_a_type_with_an_item_read_but_no_list_is_a_target():
    targets, skipped = select_targets(_resources(collection_get=None), [{"operation_id": "create_ticket"}])

    assert skipped == []
    assert [(t.create_op, t.collection_get, t.item_get) for t in targets] == [("create_ticket", None, "get_ticket")]


def test_skips_unobservable_or_non_tenant_path_create_without_guessing():
    target, skipped = select_targets(_resources(collection_get=None, item_get=None), [{"operation_id": "create_ticket"}])
    assert target == []
    assert skipped[0].reason == "not_observable"

    target, skipped = select_targets(
        _resources(path_params=("account_id",), tenant_path_params=("tenant_id",)),
        [{"operation_id": "create_ticket"}],
    )
    assert target == []
    assert skipped[0].reason == "needs_producer"


def test_excluded_and_auth_creates_are_not_planted():
    excluded, skipped = select_targets(_resources(), [{"operation_id": "create_ticket"}], excluded=["create_ticket"])
    assert excluded == [] and skipped[0].reason == "excluded"

    auth, skipped = select_targets(_resources(), [{"operation_id": "create_ticket", "op_class": "auth"}])
    assert auth == [] and skipped[0].reason == "auth_operation"


def test_extracts_created_id_and_finds_wrapped_list_entry():
    assert object_id({"data": {"ticket_id": 17}}, "ticket_id") == "17"
    assert object_id({}, "ticket_id", {"location": "/tickets/created-1"}) == "created-1"
    entries = list_entries({"data": [{"ticket_id": "t-1"}, None, "ignored"]})
    assert find_entry(entries, "t-1", "ticket_id") == {"ticket_id": "t-1"}
    assert find_entry(entries, "missing", "ticket_id") is None


def test_detects_owner_and_tenant_fields_from_readback():
    entry = {"tenant_id": "acme", "owner_id": "u-1", "active": True}
    assert owner_field(entry, ["u-1"]) == "owner_id"
    assert tenant_field(entry, "acme") == ("tenant_id", "acme")
    assert tenant_field({"workspace": "globex"}, "globex") == ("workspace", "globex")



def test_tenant_named_key_equal_to_the_creators_tenant_wins_over_earlier_names():
    assert tenant_field({"account_id": 7, "tenant_id": "acme"}, "acme") == ("tenant_id", "acme")
    # No key equals the creator's tenant: the mismatch is reported, not hidden.
    assert tenant_field({"tenant_id": "globex", "title": "acme"}, "acme") == ("tenant_id", "globex")


def test_the_shallowest_id_names_the_object_in_a_nested_reply():
    body = {"order": {"id": 9, "product": {"id": 3}, "user": {"email": "a@example.test"}}}

    assert object_id(body, "order_id") == "9"
    assert locate(body, "9", "order_id")[0] == "order"
    assert locate(body, "4", "order_id") is None
    assert owner_fields(body["order"], ["a@example.test"]) == ["user.email"]


def test_an_id_the_client_chose_is_used_when_the_reply_does_not_show_it():
    assert object_id({"message": "saved"}, "slug", sent={"slug": "s-1", "title": "x"}) == "s-1"
    assert object_id({"slug": "s-2"}, "slug", sent={"slug": "s-1"}) == "s-2"
