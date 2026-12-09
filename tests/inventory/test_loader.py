"""Inventory loader and actor-resolution contract tests."""

from __future__ import annotations

import base64
import json
import logging
from pathlib import Path

import pytest

from src.inventory.loader import InventoryLoadError, load_inventory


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
