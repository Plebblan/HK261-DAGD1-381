import os
import sys
from types import SimpleNamespace

import pytest

from src.spec.analyzer.domain_map import (
    LexicalRanker,
    SentenceTransformerRanker,
    add_api,
    add_har_apis,
    domain_key_for_operation,
    get_pipeline_domain_ranker,
)


class _Ranker:
    def score(self, _left, _right):
        return 0.9


def test_pipeline_domain_ranker_is_model_backed_and_shared():
    get_pipeline_domain_ranker.cache_clear()

    ranker = get_pipeline_domain_ranker()

    assert isinstance(ranker, SentenceTransformerRanker)
    assert ranker.local_files_only is True
    assert get_pipeline_domain_ranker() is ranker


def test_local_only_ranker_reports_an_uncached_model(monkeypatch):
    calls = {}

    class MissingModel:
        def __init__(self, model_name, *, local_files_only):
            calls["model_name"] = model_name
            calls["local_files_only"] = local_files_only
            raise FileNotFoundError("model not cached")

    monkeypatch.setitem(
        sys.modules,
        "sentence_transformers",
        SimpleNamespace(SentenceTransformer=MissingModel),
    )
    ranker = SentenceTransformerRanker(local_files_only=True)

    with pytest.raises(RuntimeError, match="Cache it before running the guarded pipeline"):
        ranker.score("source field", "target field")

    assert calls["local_files_only"] is True
    assert os.environ["HF_HUB_OFFLINE"] == "1"
    assert os.environ["TRANSFORMERS_OFFLINE"] == "1"


def test_write_request_examples_are_binding_targets_without_persisting_values():
    registry = {"schema_version": "api-domain-map/1.0", "domains": {}, "correlations": []}
    ranker = _Ranker()

    add_api(registry, {
        "domain_key": "user",
        "method": "GET",
        "path": "/users/{user_id}",
        "response": {"body": {"data": {"user_id": "user-104"}}},
    }, ranker)
    operation = add_api(registry, {
        "domain_key": "report",
        "method": "POST",
        "path": "/reports",
        "request": {"body": {"owner_id": "user-104"}},
    }, ranker)

    assert operation["status"] == "active"
    assert any(
        item["target_api"] == "POST /reports"
        and item["target_path"] == "owner_id"
        and item["relation"] == "binding_candidate"
        for item in registry["correlations"]
    )
    assert "user-104" not in repr(registry)


def test_write_without_request_body_example_remains_pending():
    registry = {"schema_version": "api-domain-map/1.0", "domains": {}, "correlations": []}

    operation = add_api(registry, {
        "domain_key": "report",
        "method": "POST",
        "path": "/reports",
    }, _Ranker())

    assert operation["status"] == "pending_examples"
    assert operation["fields"] == []


def test_domain_key_prefers_openapi_tag_then_path_segment():
    tagged = SimpleNamespace(
        operation_id="get_user", method="GET", route_template="/api/v1/users/{id}",
        tags=("User Management",),
    )
    untagged = SimpleNamespace(
        operation_id="get_user", method="GET", route_template="/api/v1/users/{id}", tags=(),
    )

    assert domain_key_for_operation(tagged) == "user_management"
    assert domain_key_for_operation(untagged) == "users"


def test_har_api_loading_builds_run_map_without_persisting_example_values():
    operations = (
        SimpleNamespace(
            operation_id="get_user", method="GET", route_template="/users/{user_id}",
            tags=("Users",), summary="Get user", description=None,
        ),
        SimpleNamespace(
            operation_id="create_report", method="POST", route_template="/reports",
            tags=("Reports",), summary="Create report", description=None,
        ),
    )
    events = [
        {
            "origin": "import", "actor": "alice", "operation_id": "get_user",
            "method": "GET", "path": "/users/101", "query": "",
            "request_redacted": {"headers": {}, "body": None},
            "response_redacted": {"user_id": 101, "display_name": "private-example"},
            "response_metadata": {"headers": {}}, "status": 200,
        },
        {
            "origin": "import", "actor": "alice", "operation_id": "create_report",
            "method": "POST", "path": "/reports", "query": "",
            "request_redacted": {"headers": {}, "body": {"owner_id": 101}},
            "response_redacted": {"report_id": "r-1"},
            "response_metadata": {"headers": {}}, "status": 201,
        },
    ]
    registry = {"schema_version": "api-domain-map/1.0", "domains": {}, "correlations": []}

    assert add_har_apis(registry, operations, events, LexicalRanker()) == 2
    assert "users" in registry["domains"] and "reports" in registry["domains"]
    assert any(
        item["target_api"] == "POST /reports"
        and item["target_path"] == "owner_id"
        and item["relation"] == "binding_candidate"
        for item in registry["correlations"]
    )
    assert "private-example" not in repr(registry)
    assert "101" not in repr(registry)
