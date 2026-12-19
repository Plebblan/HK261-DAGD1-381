from src.allowlist.builder import AllowlistBuildError, build_allowlist


def test_builds_scope_only_allowlist():
    spec = {
        "operations": [
            {"operation_id": "listUsers", "method": "GET", "route_template": "/users"},
            {"operation_id": "deleteUser", "method": "DELETE", "route_template": "/users/{id}"},
        ]
    }
    config = {
        "target_id": "tenantdesk",
        "target": {"base_url": "http://127.0.0.1:8001"},
        "scope": {"in_scope_hosts": ["127.0.0.1:8001"]},
        "undocumented_policy": "block",
    }
    result = build_allowlist(spec, config)
    assert result["target_id"] == "tenantdesk"
    assert [e["operation_id"] for e in result["entries"]] == ["listUsers", "deleteUser"]
    for entry in result["entries"]:
        # Only what decides scope (in-depth §3): no allow flag, destructiveness or tags.
        assert set(entry) == {"id", "operation_id", "method", "path", "source"} and entry["source"] == "spec"
    for key in ("approved_patterns", "destructiveness", "budgets"):
        assert key not in result
    assert result["allowlist_hash"]


def test_builder_requires_explicit_undocumented_policy():
    spec = {"operations": []}
    config = {"target_id": "x", "target": {"base_url": "http://127.0.0.1:8000"},
              "scope": {"in_scope_hosts": ["127.0.0.1:8000"]}}
    try:
        build_allowlist(spec, config)
    except AllowlistBuildError as exc:
        assert "undocumented_policy" in str(exc)
    else:
        raise AssertionError("expected config validation error")


BASE = {"target_id": "x", "target": {"base_url": "http://127.0.0.1:8000"},
        "scope": {"in_scope_hosts": ["127.0.0.1:8000"]}, "undocumented_policy": "block"}


def test_excluded_operations_and_extra_methods_are_carried():
    spec = {"operations": [{"operation_id": "listUsers", "method": "GET", "route_template": "/users"}]}
    config = {**BASE, "excluded_operations": ["listUsers"],
              "extra_methods": [{"id": "lab_reset", "method": "post", "path": "/_lab/reset", "destructiveness": "terminal"}]}
    result = build_allowlist(spec, config)
    assert result["excluded_operations"] == ["listUsers"]
    assert result["extra_methods"] == [{"id": "lab_reset", "method": "POST", "path": "/_lab/reset"}]


def test_hold_is_rejected():
    try:
        build_allowlist({"operations": []}, {**BASE, "undocumented_policy": "hold"})
    except AllowlistBuildError as exc:
        assert "block | allow_and_flag" in str(exc)
    else:
        raise AssertionError("hold was deleted (DR6)")


def test_bad_extra_methods_and_exclusions_are_rejected():
    for bad in ({"extra_methods": [{"method": "*", "path": "/a"}]},
                {"extra_methods": [{"method": "GET"}]},
                {"excluded_operations": "listUsers"}):
        try:
            build_allowlist({"operations": []}, {**BASE, **bad})
        except AllowlistBuildError:
            continue
        raise AssertionError(f"accepted {bad}")
