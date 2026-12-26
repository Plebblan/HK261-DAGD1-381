"""Inventory loader and actor-resolution contract tests."""

from __future__ import annotations

import base64
import json
import logging
from pathlib import Path

import pytest

from src.inventory.loader import InventoryLoadError, load_inventory


@pytest.fixture(autouse=True)
def _clear_registered_secrets():
    # Loading registers secret values process-wide; keep tests independent.
    from src.common.redaction import clear_secret_values

    yield
    clear_secret_values()


def _write_inventory(tmp_path: Path, text: str, *, header: bool = True) -> Path:
    """Write an inventory; the contract header (schema_version, target_id) is added unless given."""
    path = tmp_path / "inventory.yaml"
    if header and "schema_version" not in text:
        text = f"schema_version: '1.0.0'\ntarget_id: {tmp_path.name}\n" + text
    path.write_text(text, encoding="utf-8")
    return path


def _jwt(payload: dict[str, object]) -> str:
    encoded = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
    return f"eyJhbGciOiJub25lIn0.{encoded}."


def test_secret_rejected(tmp_path: Path) -> None:
    path = _write_inventory(
        tmp_path,
        "hosts: ['127.0.0.1:8000']\n"
        "actors:\n"
        "  - label: amy\n"
        "    credential_source: LAB_PASSWORD\n"
        "    identifiers:\n"
        "      password: inline-value\n",
    )
    with pytest.raises(InventoryLoadError):
        load_inventory(path)


def test_anonymous_unknown_and_no_credentials(tmp_path: Path) -> None:
    path = _write_inventory(tmp_path, "hosts: ['127.0.0.1:8000']\nactors:\n  - label: anonymous\n")
    inventory = load_inventory(path)
    assert inventory.resolve_actor() == "anonymous"
    assert inventory.resolve_actor(headers={}) == "anonymous"
    assert inventory.resolve_actor(token="opaque-token") == "unknown"
    assert "anonymous" in inventory.actors


def test_conflicting_identifiers_rejected(tmp_path: Path) -> None:
    path = _write_inventory(
        tmp_path,
        "hosts: ['127.0.0.1:8000']\nactors:\n"
        "  - label: amy\n"
        "    identifiers: {username: amy, sub: actor-amy}\n"
        "  - label: adam\n"
        "    identifiers: {username: amy, sub: actor-adam}\n",
    )
    with pytest.raises(InventoryLoadError, match="conflicting identifier"):
        load_inventory(path)


def test_duplicate_labels_rejected(tmp_path: Path) -> None:
    path = _write_inventory(
        tmp_path,
        "hosts: []\nactors:\n"
        "  - label: amy\n"
        "  - label: amy\n",
    )
    with pytest.raises(InventoryLoadError, match="duplicate actor label"):
        load_inventory(path)


def test_jwt_sub_resolves_without_verification_no_token_repr_or_log(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    path = _write_inventory(
        tmp_path,
        "hosts: []\nactors:\n"
        "  - label: actor-amy\n"
        "    identifiers: {sub: actor-amy, username: amy}\n",
    )
    inventory = load_inventory(path)
    token = _jwt({"sub": "actor-amy"})
    with caplog.at_level(logging.DEBUG):
        assert inventory.resolve_actor(headers={"aUThOrIzAtIoN": f"Bearer {token}"}) == "actor-amy"
    assert token not in repr(inventory)
    assert token not in caplog.text


def test_bound_opaque_token_only_hash_is_held(tmp_path: Path) -> None:
    path = _write_inventory(
        tmp_path,
        "hosts: []\nactors:\n"
        "  - label: actor-amy\n"
        "    identifiers: {username: amy}\n",
    )
    inventory = load_inventory(path)
    token = "opaque-session-secret"
    inventory.bind_token(token, "actor-amy")
    assert inventory.resolve_actor(token=token) == "actor-amy"
    assert token not in repr(inventory)
    assert all(len(hash_value) == 64 for hash_value in inventory._bound_token_hashes)
    assert token not in inventory._bound_token_hashes


def test_missing_credential_env_is_clear_without_value(tmp_path: Path) -> None:
    path = _write_inventory(
        tmp_path,
        "hosts: []\nactors:\n"
        "  - label: actor-amy\n"
        "    credential_source: LAB_ACTOR_AMY_PASSWORD\n",
    )
    inventory = load_inventory(path, env={})
    with pytest.raises(InventoryLoadError, match="LAB_ACTOR_AMY_PASSWORD"):
        inventory.get_credentials("actor-amy")


def test_environment_credential_resolves_at_call_time(tmp_path: Path) -> None:
    path = _write_inventory(
        tmp_path,
        "hosts: []\nactors:\n"
        "  - label: actor-amy\n"
        "    credential_source: LAB_ACTOR_AMY_PASSWORD\n",
    )
    inventory = load_inventory(path, env={"LAB_ACTOR_AMY_PASSWORD": "runtime-secret"})
    assert inventory.get_credentials("actor-amy") == {
        "LAB_ACTOR_AMY_PASSWORD": "runtime-secret"
    }


@pytest.mark.parametrize(
    "relative",
    [
        "custom1/tenantdesk/inventory.yaml",
        "custom1/shopflow/inventory.yaml",
        "custom/inventory.yaml",
        "crAPI/inventory.yaml"
    ],
)
def test_shipped_inventories_load(relative: str) -> None:
    root = Path(__file__).resolve().parents[2]
    inventory = load_inventory(root / "pipeline-test" / relative)
    assert "anonymous" in inventory.actors


def test_sessions_and_deprecated_credential_source(tmp_path: Path) -> None:
    path = _write_inventory(
        tmp_path,
        "hosts: []\nactors:\n"
        "  - label: alice\n"
        "    sessions:\n"
        "      - {session_id: alice-1, credential: env:ALICE_PW}\n"
        "      - {session_id: alice-2, credential: dotenv:ALICE_PW_2}\n"
        "  - label: bob\n"
        "    credential_source: BOB_PW\n",
    )
    (tmp_path / ".env").write_text("ALICE_PW_2='from-dotenv'\n", encoding="utf-8")
    inventory = load_inventory(path, env={"ALICE_PW": "from-env", "BOB_PW": "bob-env"})
    alice = inventory.actors["alice"]
    assert [s.session_id for s in alice.sessions] == ["alice-1", "alice-2"]
    assert inventory.get_credentials("alice") == {"ALICE_PW": "from-env"}
    assert inventory.get_credentials("alice", "alice-2") == {"ALICE_PW_2": "from-dotenv"}
    bob = inventory.actors["bob"]
    assert [(s.session_id, s.credential) for s in bob.sessions] == [("bob-1", "env:BOB_PW")]
    assert inventory.get_credentials("bob") == {"BOB_PW": "bob-env"}
    assert "from-env" not in repr(inventory) and "from-dotenv" not in repr(inventory)
    with pytest.raises(InventoryLoadError, match="unknown session"):
        inventory.get_credentials("alice", "alice-9")


@pytest.mark.parametrize(
    "actor_text, message",
    [
        ("  - label: a\n    sessions: [{session_id: a-1, credential: env:A}]\n    credential_source: A\n", "not both"),
        ("  - label: a\n    sessions: [{session_id: a-1, credential: env:A, token: t-123}]\n", "exactly one"),
        ("  - label: a\n    sessions: [{session_id: a-1}]\n", "exactly one"),
        ("  - label: a\n    sessions: [{session_id: a-1, password: lab-pass-1}]\n", "no auth block"),
        ("  - label: a\n    sessions: [{session_id: a-1, token: ''}]\n", "non-empty string"),
        ("  - label: a\n    sessions: [{session_id: a-1, token: t-123, api_key: k}]\n", "inline secret"),
        ("  - label: a\n    sessions: [{session_id: a-1, credential: env:A}, {session_id: a-1, credential: env:A}]\n",
         "duplicate session_id"),
        ("  - label: a\n    sessions: [{session_id: a-1, credential: 'plain value'}]\n", "invalid credential"),
        ("  - label: a\n    sessions: [{session_id: a-1, credential: login_flow}]\n", "no auth block"),
        ("  - label: anonymous\n    sessions: [{session_id: anon-1, credential: env:A}]\n", "anonymous"),
        ("  - label: anonymous\n    role: guest\n", "anonymous"),
        ("  - label: a\n    sessions: []\n", "non-empty list"),
    ],
)
def test_invalid_sessions_rejected(tmp_path: Path, actor_text: str, message: str) -> None:
    path = _write_inventory(tmp_path, "hosts: []\nactors:\n" + actor_text)
    with pytest.raises(InventoryLoadError, match=message):
        load_inventory(path)


AUTH_BLOCK = (
    "auth:\n"
    "  login_operation: login\n"
    "  body: {username: '{identifier.username}', password: '{secret}'}\n"
    "  token_from: $.auth_token\n"
    "  refresh_operation: refresh_token\n"
    "  x-note: kept, never read\n"
)


def test_auth_block_and_login_flow(tmp_path: Path) -> None:
    path = _write_inventory(
        tmp_path,
        "hosts: []\nactors:\n"
        "  - label: alice\n"
        "    identifiers: {username: alice}\n"
        "    sessions: [{session_id: alice-1, credential: login_flow}]\n" + AUTH_BLOCK,
    )
    inventory = load_inventory(path)
    assert inventory.auth is not None
    assert inventory.auth.login_operation == "login"
    assert inventory.auth.token_from == "$.auth_token"
    assert inventory.auth.inject is None and inventory.auth.refresh_interval_s is None
    assert inventory.auth_operations() == {"login", "refresh_token"}
    assert inventory.get_credentials("alice") == {}      # the session module logs in


def test_an_actor_may_name_its_own_login_operation(tmp_path: Path) -> None:
    actors = (
        "hosts: []\nactors:\n"
        "  - label: alice\n    identifiers: {username: alice}\n    sessions: [{session_id: a-1, password: pw-a}]\n"
        "  - label: sam\n    login_operation: supplier_login\n    identifiers: {username: sam}\n"
        "    sessions: [{session_id: s-1, password: pw-s}]\n"
    )
    inventory = load_inventory(_write_inventory(tmp_path, actors + AUTH_BLOCK))
    assert (inventory.login_operation("alice"), inventory.login_operation("sam")) == ("login", "supplier_login")
    assert inventory.auth_operations() == {"login", "supplier_login", "refresh_token"}
    assert "supplier_login" in inventory.resolve_against_spec([]).unresolved
    shown = {actor["label"]: actor.get("login_operation", "-") for actor in inventory.redacted_view()["actors"]}
    assert shown == {"alice": "-", "sam": "supplier_login", "anonymous": "-"}


@pytest.mark.parametrize(
    "actor_text, auth_text, message",
    [
        ("  - label: a\n    login_operation: x\n", "", "no auth block"),
        ("  - label: a\n    login_operation: ''\n", AUTH_BLOCK, "login_operation"),
        ("  - label: a\n    login_operation: [x, y]\n", AUTH_BLOCK, "login_operation"),
        ("  - label: anonymous\n    login_operation: x\n", AUTH_BLOCK, "anonymous"),
    ],
)
def test_invalid_actor_login_operation_rejected(tmp_path: Path, actor_text: str, auth_text: str, message: str) -> None:
    with pytest.raises(InventoryLoadError, match=message):
        load_inventory(_write_inventory(tmp_path, "hosts: []\nactors:\n" + actor_text + auth_text))


def test_no_auth_block_means_no_auth_operations(tmp_path: Path) -> None:
    inventory = load_inventory(_write_inventory(tmp_path, "hosts: []\nactors:\n  - label: anonymous\n"))
    assert inventory.auth is None and inventory.auth_operations() == frozenset()


@pytest.mark.parametrize(
    "auth_text, message",
    [
        ("auth:\n  token_from: $.t\n", "login_operation"),
        ("auth:\n  login_operation: login\n", "token_from"),
        ("auth:\n  login_operation: login\n  token_from: body.token\n", "token_from"),
        ("auth:\n  login_operation: login\n  token_from: $.t\n  inject: basic\n", "inject"),
        ("auth:\n  login_operation: login\n  token_from: $.t\n  refresh_interval_s: 0\n", "refresh_interval_s"),
        ("auth:\n  login_operation: login\n  token_from: $.t\n  scope: x\n", "unknown auth keys"),
        ("auth:\n  login_operation: login\n  token_from: $.t\n  body: {password: hunter2}\n", "inline secret"),
        ("auth:\n  login_operation: login\n  token_from: $.t\n  body: {user: '{email}'}\n", "unknown placeholder"),
    ],
)
def test_invalid_auth_rejected(tmp_path: Path, auth_text: str, message: str) -> None:
    path = _write_inventory(tmp_path, "hosts: []\nactors:\n  - label: anonymous\n" + auth_text)
    with pytest.raises(InventoryLoadError, match=message):
        load_inventory(path)


def test_secret_scan_still_covers_everything_but_auth(tmp_path: Path) -> None:
    path = _write_inventory(
        tmp_path,
        "hosts: []\nactors:\n  - label: anonymous\nseed_objects: [{api_key: inline}]\n" + AUTH_BLOCK,
    )
    with pytest.raises(InventoryLoadError, match="inline secret"):
        load_inventory(path)


def test_literal_password_and_token_in_the_inventory(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    # DR51 (owner ruling 2026-12-19): lab credentials may be written in the inventory.
    from src.common.redaction import redact_log_text, redact_payload

    path = _write_inventory(
        tmp_path,
        "hosts: []\nactors:\n"
        "  - label: alice\n"
        "    identifiers: {username: alice}\n"
        "    sessions:\n"
        "      - {session_id: alice-1, password: Lab-Alice-Pass-77}\n"
        "      - {session_id: alice-2, token: lab-opaque-token-alice}\n" + AUTH_BLOCK,
    )
    inventory = load_inventory(path)
    alice = inventory.actors["alice"]
    assert [s.kind for s in alice.sessions] == ["password", "token"]
    assert inventory.get_credentials("alice") == {"password": "Lab-Alice-Pass-77"}
    assert inventory.get_credentials("alice", "alice-2") == {"token": "lab-opaque-token-alice"}
    # never in repr, in the redacted view, or in anything that passes through redaction
    for secret in ("Lab-Alice-Pass-77", "lab-opaque-token-alice"):
        assert secret not in repr(inventory)
        assert secret not in json.dumps(inventory.redacted_view())
        assert secret not in json.dumps(redact_payload({"note": f"echo {secret}", "user": {"pw_copy": secret}}))
        assert secret not in redact_log_text(f"login failed for {secret}")
    view = inventory.redacted_view()
    assert view["actors"][0]["sessions"][0] == {"session_id": "alice-1", "password": "[REDACTED]"}


def test_secret_keys_outside_sessions_are_still_rejected(tmp_path: Path) -> None:
    path = _write_inventory(
        tmp_path,
        "hosts: []\nactors:\n  - label: a\n    password: inline\n",
    )
    with pytest.raises(InventoryLoadError):
        load_inventory(path)
    path = _write_inventory(tmp_path, "hosts: []\nactors:\n  - label: anonymous\nseed_objects: [{token: abc}]\n")
    with pytest.raises(InventoryLoadError, match="inline secret"):
        load_inventory(path)


# --- contract 1.0.0: header, registries, resources, business rules (PR-18, PR-22) ---

def test_header_is_required_and_target_id_matches_the_folder(tmp_path: Path) -> None:
    path = _write_inventory(tmp_path, "actors:\n  - label: anonymous\n", header=False)
    with pytest.raises(InventoryLoadError, match="schema_version"):
        load_inventory(path)
    path = _write_inventory(tmp_path, "schema_version: '1.0.0'\ntarget_id: other\nactors:\n  - label: anonymous\n")
    with pytest.raises(InventoryLoadError, match="target_id"):
        load_inventory(path)


def test_hosts_base_url_and_deprecated_shorthand(tmp_path: Path) -> None:
    path = _write_inventory(
        tmp_path,
        "hosts: [{base_url: 'http://127.0.0.1:5000'}, '127.0.0.1:8000']\nactors:\n  - label: anonymous\n",
    )
    inventory = load_inventory(path)
    assert inventory.hosts == ("http://127.0.0.1:5000", "http://127.0.0.1:8000")
    assert any("deprecated" in w for w in inventory.warnings)


def test_schema_rejects_what_the_contract_rejects(tmp_path: Path) -> None:
    path = _write_inventory(
        tmp_path,
        "actors:\n  - label: anonymous\nbusiness_rules:\n  object_bindings:\n    - {resource: cart, bound_to: user}\n",
    )
    with pytest.raises(InventoryLoadError, match="does not match the contract"):
        load_inventory(path)     # bound_to user needs owner_field


def test_registries_are_closed(tmp_path: Path) -> None:
    path = _write_inventory(
        tmp_path,
        "roles: [{name: user}]\ntenants: [acme]\nactors:\n"
        "  - label: a\n    role: admin\n    tenant: acme\n",
    )
    with pytest.raises(InventoryLoadError, match="roles registry"):
        load_inventory(path)
    path = _write_inventory(
        tmp_path,
        "roles: [{name: user}]\ntenants: [acme]\nactors:\n"
        "  - label: a\n    role: user\n    tenant: globex\n",
    )
    with pytest.raises(InventoryLoadError, match="tenants registry"):
        load_inventory(path)


BOOKS = (
    "resources:\n"
    "  - {name: book, id_params: [book_title], operations: ['GET /books/v1/{book_title}']}\n"
    "business_rules:\n"
    "  object_bindings:\n"
    "    - {resource: book, bound_to: user, owner_field: owner}\n"
    "    - {resource: ghost, bound_to: public}\n"
    "  role_operations:\n"
    "    - {role: user, exhaustive: true, operations: [get_book], paths: ['GET /users/v1/*']}\n"
    "  field_policy:\n"
    "    - {resource: book, read: {user: [title, secret_ref]}, exhaustive: false}\n"
    "  safe_status_overrides: {get_book: [400]}\n"
    "  state_rules:\n"
    "    - {resource: book, state_field: status, transitions: [{op: publish, from: [draft], to: published}]}\n"
    "x-note: kept\n"
)


def test_resources_and_business_rules(tmp_path: Path) -> None:
    path = _write_inventory(tmp_path, "actors:\n  - label: alice\n    role: user\n" + BOOKS)
    inventory = load_inventory(path)
    rules = inventory.business_rules
    assert inventory.policy_source == "hybrid" and inventory.hints_hash()
    assert list(inventory.resources) == ["book"]
    assert [b.resource for b in rules.object_bindings] == ["book"]          # ghost ignored
    assert any("ghost" in w for w in inventory.warnings)
    assert rules.role_operations[0].exhaustive and rules.field_policy[0].read == {"user": ("title", "secret_ref")}
    assert rules.safe_status_overrides == {"get_book": (400,)}
    assert rules.state_rules[0].transitions[0].from_states == ("draft",)
    assert inventory.extensions == {"x-note": "kept"}


def test_inventory_hash_is_stable_and_never_over_secrets(tmp_path: Path) -> None:
    text = "actors:\n  - label: alice\n    sessions: [{session_id: a-1, token: lab-token-AAAA}]\n"
    first = load_inventory(_write_inventory(tmp_path, text)).inventory_hash()
    other = load_inventory(_write_inventory(tmp_path, text.replace("AAAA", "BBBB"))).inventory_hash()
    assert first == other            # the hash is over the redacted view


def test_resolve_against_spec_expands_globs_and_warns(tmp_path: Path) -> None:
    from src.spec.loader import NormalizedOperation

    ops = [
        NormalizedOperation("get_book", "GET", "/books/v1/{book_title}"),
        NormalizedOperation("get_user", "GET", "/users/v1/{username}"),
        NormalizedOperation("delete_user", "DELETE", "/users/v1/{username}"),
        NormalizedOperation("get_user_email", "GET", "/users/v1/{username}/email"),
    ]
    path = _write_inventory(tmp_path, "actors:\n  - label: alice\n    role: user\n" + BOOKS)
    resolution = load_inventory(path).resolve_against_spec(ops)
    (entry, allowed), = resolution.role_operations
    assert allowed == {"get_book", "get_user"}       # * is one segment; DELETE excluded by method
    assert set(resolution.unresolved) == {"publish"}
    assert any("publish" in w for w in resolution.warnings)


@pytest.mark.parametrize("name", ["vampi", "crapi", "multitenant"])
def test_contract_examples_load(tmp_path: Path, name: str) -> None:
    import yaml

    root = Path(__file__).resolve().parents[2]
    raw = yaml.safe_load((root / "docs" / "Contracts" / "examples" / f"inventory.{name}.example.yaml").read_text())
    folder = tmp_path / raw["target_id"]
    folder.mkdir()
    (folder / "inventory.yaml").write_text(yaml.safe_dump(raw), encoding="utf-8")
    inventory = load_inventory(folder / "inventory.yaml")
    assert inventory.target_id == raw["target_id"]


def _fake_spec(operations, schemas):
    from types import SimpleNamespace

    return SimpleNamespace(operations=tuple(operations), schemas=schemas)


def test_field_names_are_checked_against_the_resource_schema(tmp_path: Path) -> None:
    from src.spec.loader import NormalizedOperation

    components = {
        "Book": {"allOf": [
            {"type": "object", "properties": {"title": {"type": "string"}, "owner": {"type": "string"}}},
            {"properties": {"meta": {"type": "object", "properties": {"secret_ref": {"type": "string"}}}}},
        ]},
    }
    ops = [NormalizedOperation("get_book", "GET", "/books/v1/{book_title}")]
    text = (
        "actors:\n  - label: alice\n    role: user\n"
        "resources:\n  - {name: book, id_params: [book_title], schemas: ['#/components/schemas/Book']}\n"
        "business_rules:\n"
        "  object_bindings:\n    - {resource: book, bound_to: user, owner_field: owner}\n"
        "  field_policy:\n    - {resource: book, read: {user: [title, secret_ref, nope]}}\n"
        "  state_rules:\n    - {resource: book, state_field: state}\n"
    )
    resolution = load_inventory(_write_inventory(tmp_path, text)).resolve_against_spec(_fake_spec(ops, components))
    assert resolution.resource_fields["book"] >= {"title", "owner", "meta", "meta.secret_ref"}
    assert set(resolution.unknown_fields) == {("book", "nope"), ("book", "state")}
    rules = resolution.business_rules
    assert [b.owner_field for b in rules.object_bindings] == ["owner"]   # known field: kept
    assert rules.state_rules == ()                                        # unknown state_field: dropped
    assert rules.field_policy[0].read["user"] == ("title", "secret_ref")   # unknown field dropped
    assert any("nope" in w for w in resolution.warnings)


def test_fields_fall_back_to_operation_bodies_and_survive_recursion(tmp_path: Path) -> None:
    from src.spec.loader import NormalizedOperation

    components = {"Node": {"type": "object", "properties": {"id": {}, "child": {"$ref": "#/components/schemas/Node"}}}}
    op = NormalizedOperation(
        "get_order", "GET", "/orders/{order_id}",
        response_schemas={"200": {"application/json": {"type": "object", "properties": {
            "status": {"type": "string"}, "tree": {"$ref": "#/components/schemas/Node"}}}}},
    )
    text = (
        "actors:\n  - label: alice\n"
        "resources:\n  - {name: order, id_params: [order_id], operations: [get_order]}\n"
        "  - {name: note, id_params: [note_id]}\n"
        "business_rules:\n"
        "  object_bindings:\n    - {resource: order, bound_to: user, owner_field: buyer}\n"
        "  state_rules:\n    - {resource: order, state_field: status}\n"
    )
    resolution = load_inventory(_write_inventory(tmp_path, text)).resolve_against_spec(_fake_spec([op], components))
    assert {"status", "tree.id", "tree.child"} <= resolution.resource_fields["order"]
    assert resolution.unknown_fields == (("order", "buyer"),)
    assert resolution.business_rules.object_bindings == ()
    assert [r.state_field for r in resolution.business_rules.state_rules] == ["status"]
    assert any("'note'" in w and "no schema" in w for w in resolution.warnings)
