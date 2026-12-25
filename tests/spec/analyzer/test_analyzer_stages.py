from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from src.spec.analyzer.artifacts import dump_artifact
from src.spec.analyzer.classify import classify_operations, to_artifact as operations_artifact
from src.spec.analyzer.deps import build_dependency_graph, to_artifact as deps_artifact
from src.spec.analyzer.fields import classify_fields
from src.spec.analyzer.stage import stage_analyze
from src.spec.loader import NormalizedOperation, NormalizedSpec, load_spec


ROOT = "lab-apps/custom_1/docs"


def test_lab_operation_counts_and_auth_classification():
    for path in (f"{ROOT}/tenantdesk/openapi_tenantdesk.json", f"{ROOT}/shopflow/openapi_shopflow.json"):
        spec = load_spec(path)
        rows = classify_operations(spec)
        assert len(rows) == len(spec.operations)
        auth = [row for row in rows if row.op_class == "auth"]
        assert auth
        assert all(row.op_class in {"auth", "business"} for row in rows)
        assert dump_artifact(operations_artifact(rows)) == dump_artifact(operations_artifact(classify_operations(spec)))


def test_operation_observation_and_unmatched_count():
    spec = load_spec(f"{ROOT}/tenantdesk/openapi_tenantdesk.json")
    op = spec.operations[0]
    events = [
        {"origin": "import", "operation_id": op.operation_id},
        {"origin": "import", "method": "GET", "path": "/no/such/route"},
    ]
    records = classify_operations(spec, events)
    assert next(row for row in records if row.operation_id == op.operation_id).observed_in_har
    assert operations_artifact(records, spec=spec, events=events)["unmatched_event_count"] == 1


def test_har_edge_is_actor_scoped_and_redactions_are_ignored():
    spec = load_spec(f"{ROOT}/tenantdesk/openapi_tenantdesk.json")
    producer, consumer = spec.operations[:2]
    events = [
        {"origin": "import", "actor": "a", "operation_id": producer.operation_id, "response_redacted": {"ticket": {"id": "ticket-1234"}}},
        {"origin": "import", "actor": "b", "operation_id": consumer.operation_id, "path": "/tickets/ticket-1234", "request_redacted": {}},
        {"origin": "import", "actor": "a", "operation_id": consumer.operation_id, "path": "/tickets/ticket-1234", "request_redacted": {}},
    ]
    edges = build_dependency_graph(spec, events)
    har = [edge for edge in edges if edge.tier == "har"]
    # Only the same-actor pair can contribute an observation.
    assert all(edge.observation_count >= 1 for edge in har)
    redacted = [{"origin": "import", "actor": "a", "operation_id": producer.operation_id, "response_redacted": {"id": "<redacted>"}},
                {"origin": "import", "actor": "a", "operation_id": consumer.operation_id, "path": "/tickets/<redacted>"}]
    assert not any(edge.tier == "har" for edge in build_dependency_graph(spec, redacted))
    assert dump_artifact(deps_artifact(edges)) == dump_artifact(deps_artifact(build_dependency_graph(spec, events)))


def test_field_records_are_deterministic_and_find_ownership_signals():
    spec = load_spec(f"{ROOT}/tenantdesk/openapi_tenantdesk.json")
    first = classify_fields(spec)
    assert dump_artifact(first) == dump_artifact(classify_fields(spec))
    assert any(row["classification"] in {"ownership_bearing", "server_controlled"} and row["field_name"].rsplit(".", 1)[-1] in {"role", "tenant_id", "owner_id"} for row in first["fields"])


def test_response_only_fields_are_not_marked_user_writable():
    spec = load_spec(f"{ROOT}/shopflow/openapi_shopflow.json")
    result = classify_fields(spec)
    response_only = {row["field_name"] for row in result["fields"] if row["classification"] == "server_controlled" and "response_only" in row["signals"]}
    assert response_only
    assert not any(row["classification"] == "user_writable" and row["field_name"] in response_only for row in result["fields"])


def test_undeclared_har_response_field_is_signaled():
    spec = load_spec(f"{ROOT}/tenantdesk/openapi_tenantdesk.json")
    result = classify_fields(spec, [{"origin": "import", "actor": "a", "response_redacted": json.dumps({"experimental_flag": True})}])
    assert any(row["field_name"] == "experimental_flag" and "har_undeclared" in row["signals"] for row in result["fields"])


def test_openapi_link_and_recursive_schema_are_finite():
    producer = NormalizedOperation(
        "create_ticket", "POST", "/tickets", responses={"201": {"links": {
            "getTicket": {"operationId": "get_ticket", "parameters": {"ticket_id": "$response.body#/id"}}
        }}}, response_schemas={"201": {"application/json": {"type": "object", "properties": {"id": {"type": "string"}}}}}
    )
    consumer = NormalizedOperation(
        "get_ticket", "GET", "/tickets/{ticket_id}",
        parameters=({"name": "ticket_id", "in": "path", "schema": {"type": "string"}},),
        response_schemas={"200": {"application/json": {"type": "object", "properties": {"child": {"$ref": "#/components/schemas/Node"}}}}},
    )
    spec = NormalizedSpec("synthetic", "3.0.0", {}, (), None, {"Node": {"type": "object", "properties": {"child": {"$ref": "#/components/schemas/Node"}}}}, {}, (producer, consumer))
    edges = build_dependency_graph(spec)
    assert any(edge.basis == "openapi_link" and edge.producer_field == "id" for edge in edges)
    assert len(classify_fields(spec)["fields"]) < 20
    har_events = [
        {"origin": "import", "actor": "same", "operation_id": "create_ticket", "response_redacted": {"id": "ticket-1234"}},
        {"origin": "import", "actor": "same", "operation_id": "get_ticket", "path": "/tickets/ticket-1234"},
    ]
    combined = build_dependency_graph(spec, har_events)
    observed = next(edge for edge in combined if edge.producer_op == "create_ticket" and edge.consumer_op == "get_ticket" and edge.consumer_param == "ticket_id")
    assert observed.tier == "har" and observed.metadata["spec_basis"] == "openapi_link"


def _operation(operation_id, method, route, *, params=(), response=None, request=None):
    """Operation with untyped (name, location) parameters and optional JSON response and request schemas."""
    return NormalizedOperation(
        operation_id, method, route,
        parameters=tuple({"name": name, "in": where, "schema": {}} for name, where in params),
        request_body={"content": {"application/json": {"schema": request}}} if request else None,
        response_schemas={"200": {"application/json": response}} if response else {},
    )


def _spec(*operations):
    return NormalizedSpec("synthetic", "3.0.0", {}, (), None, {}, {}, operations)


def _edges(producer, consumer, response, **request):
    """(producer field, consumer parameter) -> tier, after one actor calls the producer and then the consumer."""
    events = [
        {"origin": "import", "actor": "a", "ts": "1", "operation_id": producer.operation_id, "path": producer.route_template, "response_redacted": response},
        {"origin": "import", "actor": "a", "ts": "2", "operation_id": consumer.operation_id, "path": consumer.route_template, **request},
    ]
    return {(edge.producer_field, edge.consumer_param): edge.tier for edge in build_dependency_graph(_spec(producer, consumer), events)}


def _object(**properties):
    return {"type": "object", "properties": properties}


def test_integer_id_links_to_a_path_parameter():
    create = _operation("create_order", "POST", "/orders")
    get = _operation("get_order", "GET", "/orders/{ref}", params=[("ref", "path")])
    assert _edges(create, get, {"id": 827}, path="/orders/827") == {("id", "ref"): "har"}
    assert _edges(create, get, {"id": 827}, path="/orders/828") == {}


def test_query_string_values_link_to_query_parameters():
    create = _operation("create_report", "POST", "/reports")
    get = _operation("get_report", "GET", "/report", params=[("ref", "query")])
    assert _edges(create, get, {"id": "rep-1"}, query="limit=5&ref=rep-1") == {("id", "ref"): "har"}


def test_top_level_list_response_yields_edges():
    listing = _operation("list_orders", "GET", "/orders")
    get = _operation("get_order", "GET", "/orders/{ref}", params=[("ref", "path")])
    response = [{"id": "ord-1"}, {"id": "ord-2"}]
    assert _edges(listing, get, response, path="/orders/ord-2") == {("id", "ref"): "har"}
    assert _edges(listing, get, json.dumps(response), path="/orders/ord-2") == {("id", "ref"): "har"}


def test_request_body_confirms_the_spec_edge_and_headers_are_ignored():
    schema = _object(code={"type": "string"})
    listing = _operation("list_mechanics", "GET", "/mechanics", response=schema)
    contact = _operation("contact", "POST", "/contact", request=schema)
    request = {"headers": {"x-code": "MECH1"}, "body": {"code": "MECH1"}}
    assert _edges(listing, contact, {"code": "MECH1"}, request_redacted=request) == {("code", "code"): "har"}


def test_nested_response_field_confirms_the_spec_edge():
    listing = _operation("list_mechanics", "GET", "/mechanics", response=_object(data=_object(code={"type": "string"})))
    get = _operation("get_mechanic", "GET", "/mechanics/{code}", params=[("code", "path")])
    assert _edges(listing, get, {"data": {"code": "MECH1"}}, path="/mechanics/MECH1") == {("data.code", "code"): "har"}


def test_query_filter_of_a_reading_get_is_not_a_mass_assignment_candidate():
    listing = _operation("list_orders", "GET", "/orders", params=[("owner_id", "query")], response=_object(owner_id={"type": "string"}))
    assert classify_fields(_spec(listing))["mass_assignment_candidates"] == []


@pytest.mark.xfail(strict=True, reason="known gap: query inputs of a GET that writes are not considered for mass assignment")
def test_query_input_of_a_writing_get_is_a_mass_assignment_candidate():
    create = _operation("create_report", "GET", "/reports/create", params=[("owner_id", "query")], response=_object(owner_id={"type": "string"}))
    assert {"operation_id": "create_report", "field_name": "owner_id"} in classify_fields(_spec(create))["mass_assignment_candidates"]


def _response(actor, body, *, operation_id="get_item", status=200):
    return {"origin": "import", "actor": actor, "operation_id": operation_id, "status": status, "response_redacted": body}


def _field_signals(spec, *responses):
    """(field name, classification) -> signals, after each actor called one operation and got its response body."""
    events = [_response(actor, body) for actor, body in responses]
    return {(row["field_name"], row["classification"]): row["signals"] for row in classify_fields(spec, events)["fields"]}


def test_fields_of_a_top_level_list_response_are_signaled():
    response = [{"flag": True}, {"flag": False}]
    expected = {("flag", "server_controlled"): ("har_undeclared",)}
    assert _field_signals(_spec(), ("a", response)) == expected
    assert _field_signals(_spec(), ("a", json.dumps(response))) == expected


def test_camel_case_response_fields_keep_their_observations():
    signals = _field_signals(_spec(), ("a", {"id": 1, "secretFlag": 1}), ("b", {"id": 2}))
    assert signals == {
        ("id", "server_controlled"): ("har_undeclared",),
        ("secretFlag", "server_controlled"): ("har_undeclared",),
        ("secretFlag", "sensitive_candidate"): ("per_actor_presence_difference",),
    }


def test_declared_field_is_not_undeclared_because_another_case_was_observed():
    create = _operation("create_order", "POST", "/orders", request=_object(Quantity={"type": "integer"}))
    signals = _field_signals(_spec(create), ("a", {"quantity": 2}))
    assert ("quantity", "server_controlled") in signals
    assert ("Quantity", "server_controlled") not in signals


@pytest.mark.parametrize("name, expected", [
    ("role", "ownership_bearing"), ("Role", "ownership_bearing"), ("userRole", "ownership_bearing"),
    ("admin", "ownership_bearing"), ("isAdmin", "ownership_bearing"), ("is-admin", "ownership_bearing"),
    ("ISADMIN", "ownership_bearing"), ("OwnerID", "ownership_bearing"), ("TenantID", "ownership_bearing"),
    ("userId", "ownership_bearing"), ("userid", "ownership_bearing"),
    ("Price", "sensitive_candidate"), ("discountPct", "sensitive_candidate"), ("costInternal", "sensitive_candidate"),
    ("username", None), ("userAgent", None), ("status_code", None),
])
def test_name_patterns_match_in_any_naming_style(name, expected):
    signals = _field_signals(_spec(), ("a", {name: "x"}))
    assert [kind for (_, kind), fired in signals.items() if "name_pattern" in fired] == ([expected] if expected else [])


def test_camel_case_owner_field_of_a_write_is_a_mass_assignment_candidate():
    owner = _object(ownerId={"type": "string"})
    create = _operation("create_order", "POST", "/orders", request=owner, response=owner)
    assert classify_fields(_spec(create))["mass_assignment_candidates"] == [{"operation_id": "create_order", "field_name": "ownerId"}]


_FULL, _PARTIAL = {"id": 1, "limit": 5}, {"id": 2}


@pytest.mark.parametrize("events, expected", [
    pytest.param([_response("a", _FULL), _response("b", _PARTIAL)], {"limit"}, id="hidden from one actor"),
    pytest.param([_response("a", {"items": [_FULL]}), _response("b", {"items": [_PARTIAL]})], {"items.limit"}, id="hidden inside a list"),
    pytest.param([_response("a", _FULL), _response("b", _PARTIAL, operation_id="get_other")], set(), id="different operations"),
    pytest.param([_response("a", _FULL), _response("b", {"detail": "no"}, status=403)], set(), id="failed call"),
    pytest.param([_response("a", _FULL), _response("unknown", _PARTIAL)], set(), id="unknown actor"),
    pytest.param([_response("a", _FULL), _response("a", _PARTIAL)], set(), id="same actor twice"),
    pytest.param([_response("a", [_FULL]), _response("b", [])], set(), id="empty list response"),
    pytest.param([_response("a", {"items": [_FULL]}), _response("b", {"items": []})], set(), id="empty nested list"),
    pytest.param([_response("a", {"id": 1, "tags": ["x"]}), _response("b", {"id": 2, "tags": []})], set(), id="present but empty"),
])
def test_field_hidden_from_some_actors_is_a_sensitive_candidate(events, expected):
    rows = classify_fields(_spec(), events)["fields"]
    assert {row["field_name"] for row in rows if "per_actor_presence_difference" in row["signals"]} == expected


def _orders_and_tickets(order_state):
    """Orders only return ``state``, tickets accept it; with the resource type of each operation."""
    text = {"type": "string"}
    order, ticket = _object(item=text, state=order_state), _object(state=text)
    spec = _spec(
        _operation("create_order", "POST", "/orders", request=_object(item=text), response=order),
        _operation("get_order", "GET", "/orders/{id}", response=order),
        _operation("patch_ticket", "PATCH", "/tickets/{id}", request=ticket, response=ticket),
    )
    return spec, {"create_order": "orders", "get_order": "orders", "patch_ticket": "tickets"}


def test_same_field_name_is_classified_per_resource_type():
    spec, types = _orders_and_tickets({"type": "string"})
    rows = classify_fields(spec, types=types)["fields"]
    assert {(row["resource"], row["field_name"], row["classification"], row["signals"]) for row in rows if row["field_name"] != "item"} == {
        ("orders", "state", "server_controlled", ("response_only",)),
        ("tickets", "state", "user_writable", ("accepted_by_request_schema",)),
    }


def test_read_only_field_of_one_resource_does_not_flag_another():
    spec, types = _orders_and_tickets({"type": "string", "readOnly": True})
    assert classify_fields(spec, types=types)["mass_assignment_candidates"] == []


def test_observed_fields_belong_to_the_resource_of_their_operation():
    spec, types = _orders_and_tickets({"type": "string"})
    events = [_response("a", {"state": "open", "item": "x"}, operation_id="patch_ticket"), _response("a", {"debug": 1}, operation_id=None)]
    rows = classify_fields(spec, events, types)["fields"]
    assert {(row["resource"], row["field_name"]) for row in rows if "har_undeclared" in row["signals"]} == {("tickets", "item"), ("unmapped", "debug")}


def test_analyze_stage_groups_fields_by_resource_type(tmp_path):
    schema = {"application/json": {"schema": _object(state={"type": "string"})}}
    ok = {"200": {"description": "ok", "content": schema}}
    openapi = tmp_path / "openapi.json"
    openapi.write_text(json.dumps({"openapi": "3.0.3", "info": {"title": "t", "version": "1"}, "paths": {
        "/orders": {"get": {"operationId": "list_orders", "responses": ok}},
        "/tickets": {"post": {"operationId": "create_ticket", "requestBody": {"content": schema}, "responses": ok}},
    }}), encoding="utf-8")
    ctx = SimpleNamespace(inputs={"openapi": openapi}, store=SimpleNamespace(get_events=lambda run_id: []), run_id="r-1", run_dir=tmp_path)
    stage_analyze(ctx)
    fields = json.loads((tmp_path / "artifacts" / "fields.json").read_text(encoding="utf-8"))["fields"]
    types = json.loads((tmp_path / "artifacts" / "resources.json").read_text(encoding="utf-8"))["operations"]
    assert {(row["resource"], row["classification"]) for row in fields} == {
        (types["list_orders"]["type"], "server_controlled"), (types["create_ticket"]["type"], "user_writable"),
    }


_TEXT = {"type": "string"}


@pytest.mark.parametrize("schema, body, observed, undeclared", [
    pytest.param(_object(items={"type": "array", "items": _object(price=_TEXT)}), {"items": [{"price": "1"}]},
                 {"items", "items.price"}, set(), id="declared nested field"),
    pytest.param(_object(customer=_object(role=_TEXT)), {"customer": {"role": "x"}, "role": "y"},
                 {"customer", "customer.role", "role"}, {"role"}, id="same name declared elsewhere"),
    pytest.param(_object(id=_TEXT), {"id": "1", "meta": {"debug": 1}},
                 {"id", "meta", "meta.debug"}, {"meta", "meta.debug"}, id="undeclared nested field"),
])
def test_observed_fields_are_compared_with_the_spec_by_full_path(schema, body, observed, undeclared):
    rows = classify_fields(_spec(_operation("get_item", "GET", "/items/{id}", response=schema)), [_response("a", body)])["fields"]
    assert {row["field_name"] for row in rows} == observed
    assert {row["field_name"] for row in rows if "har_undeclared" in row["signals"]} == undeclared
