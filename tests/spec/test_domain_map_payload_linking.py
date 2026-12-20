from types import SimpleNamespace

from src.spec.analyzer.domain_map import add_api
from src.synth.body import RequestDraft
from src.synth.domain_map import link_request_body


class _Ranker:
    def score(self, _left, _right):
        return 0.9


def _registry():
    registry = {"schema_version": "api-domain-map/1.0", "domains": {}, "correlations": []}
    ranker = _Ranker()
    add_api(registry, {
        "domain_key": "user",
        "method": "GET",
        "path": "/users/{user_id}",
        "response": {"body": {"user_id": 41}},
    }, ranker)
    add_api(registry, {
        "domain_key": "report",
        "method": "POST",
        "path": "/reports",
        "request": {"body": {"owner_id": 41}},
    }, ranker)
    return registry


def _events():
    return [
        {
            "origin": "import",
            "actor": "alice",
            "operation_id": "get_user",
            "status": 200,
            "response_redacted": {"user_id": 41},
        },
        {
            "origin": "import",
            "actor": "alice",
            "operation_id": "create_report",
            "status": 201,
            "request_redacted": {"body": {"owner_id": 41}},
        },
    ]


def test_link_request_body_uses_same_actor_observed_value_and_records_origin():
    draft = RequestDraft({"owner_id": 0}, {"owner_id": "type"})
    events = _events()
    events.append({
        "origin": "system",
        "actor": "alice",
        "operation_id": "get_user",
        "status": 200,
        "response_redacted": {"user_id": 54},
    })

    linked = link_request_body(
        draft,
        SimpleNamespace(method="POST", route_template="/reports"),
        actor="alice",
        registry=_registry(),
        events=events,
        api_operation_ids={
            "GET /users/{user_id}": "get_user",
            "POST /reports": "create_report",
        },
    )

    assert linked.body == {"owner_id": 54}
    assert linked.filled_from["owner_id"] == "domain_map"


def test_candidate_without_same_actor_observed_flow_keeps_schema_value():
    draft = RequestDraft({"owner_id": 0}, {"owner_id": "type"})
    events = _events()
    events[1]["actor"] = "bob"

    linked = link_request_body(
        draft,
        SimpleNamespace(method="POST", route_template="/reports"),
        actor="alice",
        registry=_registry(),
        events=events,
        api_operation_ids={
            "GET /users/{user_id}": "get_user",
            "POST /reports": "create_report",
        },
    )

    assert linked is draft
