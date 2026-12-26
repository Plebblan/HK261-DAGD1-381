"""Effective tags of GETs whose inputs travel in the query string."""

from __future__ import annotations

from src.inference.send_policy import may_send
from src.inference.tags import TagBook, create_operations
from src.spec.analyzer.deps import build_dependency_graph
from src.spec.analyzer.resources import build_resources
from src.spec.loader import load_spec


CRAPI = "lab-apps/crAPI/docs/openapi-spec/crapi-openapi-spec.json"


def test_get_that_writes_through_its_query_is_not_sent_as_a_read():
    """crAPI creates a service report with a GET; none of its query inputs is named like an id."""
    spec = load_spec(CRAPI)
    resources = build_resources(spec, edges=build_dependency_graph(spec))
    book = TagBook(resources["operations"], frozenset())
    tag = book.tag("create_service_report").tag
    assert tag == "unknown"
    assert not may_send("GET", tag, stage="probe").allowed
    assert book.tag("get_recent_posts").tag == "read"


def _operations(**routes):
    """Operation records from ``name="METHOD /path kind"``."""
    return {name: dict(zip(("method", "route_template", "kind"), text.split())) for name, text in routes.items()}


def test_a_post_creates_only_when_its_own_path_can_be_read():
    operations = _operations(
        add="POST /tickets create", list="GET /tickets collection_read", order="POST /shop/orders create",
        order_get="GET /shop/orders/{order_id} item_read", validate="POST /coupons/validate create",
        history="GET /coupons/validate/{id}/history action_read", login="POST /sessions create", sessions="GET /sessions collection_read",
        edit="PUT /tickets/{id} item_write",
    )

    assert create_operations(operations, frozenset({"login"})) == {"add", "order"}


def test_an_excluded_create_keeps_the_unknown_tag():
    operations = _operations(add="POST /tickets create", list="GET /tickets collection_read")
    creates = create_operations(operations)

    assert TagBook(operations, creates).tag("add").tag == "create"
    assert TagBook(operations, creates, excluded=frozenset({"POST /tickets"})).tag("add").tag == "unknown"
