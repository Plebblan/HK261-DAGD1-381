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


def _write_inventory(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "inventory.yaml"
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
    path = _write_inventory(tmp_path, "hosts: ['127.0.0.1:8000']\nactors: []\n")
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
        "tenantdesk/inventory.yaml",
        "shopflow/inventory.yaml",
        "custom/inventory.yaml",
    ],
)
def test_shipped_inventories_load(relative: str) -> None:
    root = Path(__file__).resolve().parents[2]
    inventory = load_inventory(root / "config" / relative)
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


def test_no_auth_block_means_no_auth_operations(tmp_path: Path) -> None:
    inventory = load_inventory(_write_inventory(tmp_path, "hosts: []\nactors: []\n"))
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
    path = _write_inventory(tmp_path, "hosts: []\nactors: []\n" + auth_text)
    with pytest.raises(InventoryLoadError, match=message):
        load_inventory(path)


def test_secret_scan_still_covers_everything_but_auth(tmp_path: Path) -> None:
    path = _write_inventory(
        tmp_path,
        "hosts: []\nactors: []\nseed_objects: [{api_key: inline}]\n" + AUTH_BLOCK,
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
    path = _write_inventory(tmp_path, "hosts: []\nactors: []\nseed_objects: [{token: abc}]\n")
    with pytest.raises(InventoryLoadError, match="inline secret"):
        load_inventory(path)
