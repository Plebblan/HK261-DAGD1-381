from types import SimpleNamespace

from src.planting.stage import _State, _record_runtime_api
from src.spec.analyzer.domain_map import LexicalRanker


def test_successful_runtime_response_updates_and_persists_run_map(tmp_path):
    operation = SimpleNamespace(
        operation_id="create_user", method="POST", route_template="/users",
        tags=("Users",), summary="Create user", description=None,
    )
    registry = {"schema_version": "api-domain-map/1.0", "domains": {}, "correlations": []}
    map_path = tmp_path / "domain-map.yaml"
    state = _State(domain_map_path=map_path, domain_ranker=LexicalRanker())

    _record_runtime_api(
        state, registry, operation, "alice",
        {"email": "private@example.test"}, {"user_id": 42}, 201,
    )

    assert registry["domains"]["users"]["operations"][0]["status"] == "active"
    assert "private@example.test" not in map_path.read_text(encoding="utf-8")
    assert "42" not in map_path.read_text(encoding="utf-8")
    assert state.runtime_responses[0]["response_redacted"] == {"user_id": 42}


def test_failed_runtime_response_does_not_update_map(tmp_path):
    operation = SimpleNamespace(
        operation_id="create_user", method="POST", route_template="/users",
        tags=("Users",), summary="Create user", description=None,
    )
    registry = {"schema_version": "api-domain-map/1.0", "domains": {}, "correlations": []}
    state = _State(domain_map_path=tmp_path / "domain-map.yaml", domain_ranker=LexicalRanker())

    _record_runtime_api(state, registry, operation, "alice", {}, {"error": "failed"}, 500)

    assert registry["domains"] == {}
    assert state.runtime_responses == []
    assert not state.domain_map_path.exists()
