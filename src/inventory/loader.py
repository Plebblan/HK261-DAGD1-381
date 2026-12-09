"""Inventory loader for hosts, actors, credential sources, and token-to-actor resolution."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

import yaml


class InventoryLoadError(ValueError):
    """Raised when an inventory configuration is invalid or contains inline secrets."""


@dataclass(frozen=True)
class ActorConfig:
    """Configured actor definition without persisted secret values."""

    label: str
    role: str | None = None
    tenant: str | None = None
    credential_source: str | None = None
    identifiers: tuple[str, ...] = ()
    identifier_claims: dict[str, tuple[str, ...]] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class Inventory:
    """In-memory target inventory used by ingest, client, and planting."""

    target_id: str
    hosts: tuple[str, ...] = ()
    actors: dict[str, ActorConfig] = field(default_factory=dict)
    seed_objects: tuple[dict[str, Any], ...] = ()
    _env: Mapping[str, str] | None = field(default=None, repr=False, compare=False)
    _env_files: tuple[Path, ...] = field(default_factory=tuple, repr=False, compare=False)
    _bound_token_hashes: dict[str, str] = field(default_factory=dict, repr=False, compare=False)

    def bind_token(self, token: str, label: str) -> None:
        """Bind an opaque token in memory using only a SHA-256 token hash."""
        if not isinstance(token, str) or not token:
            raise InventoryLoadError("token must be a non-empty string")
        if label not in self.actors:
            raise InventoryLoadError("unknown actor label in token binding")
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        self._bound_token_hashes[token_hash] = label

    def resolve_actor(
        self,
        headers: Mapping[str, str] | None = None,
        token: str | None = None,
    ) -> str:
        """Resolve an actor label from a bearer token or opaque session binding.

        JWT payloads are decoded in memory without signature verification or
        network access. No token is persisted or included in logs or repr.
        """
        bearer_token: str | None = token
        authorization_present = False
        if headers is not None:
            for name, value in headers.items():
                if str(name).lower() == "authorization":
                    authorization_present = True
                    value_text = str(value).strip()
                    if value_text.lower().startswith("bearer "):
                        bearer_token = value_text[7:].strip()
                    break

        if bearer_token is None:
            return "unknown" if authorization_present else "anonymous"
        if not bearer_token:
            return "unknown"

        bound_label = self._bound_token_hashes.get(
            hashlib.sha256(bearer_token.encode("utf-8")).hexdigest()
        )
        if bound_label is not None:
            return bound_label

        payload = _decode_jwt_payload(bearer_token)
        if payload is None:
            return "unknown"

        claim_value_pairs: list[tuple[str, str]] = []
        for claim_name, claim_value in payload.items():
            if isinstance(claim_value, (str, int, float)):
                claim_value_pairs.append((str(claim_name), str(claim_value)))

        for label, actor in self.actors.items():
            if label == "anonymous":
                continue
            values = set(actor.identifiers)
            for claim_name, claim_values in actor.identifier_claims.items():
                values.update(claim_values)
                for payload_claim, payload_value in claim_value_pairs:
                    if payload_claim == claim_name and payload_value in claim_values:
                        return label
            if ("sub" in payload and payload["sub"] is not None
                    and str(payload["sub"]) in values):
                return label
        return "unknown"

    def get_credentials(self, actor_label: str) -> dict[str, str]:
        """Resolve an actor credential source from the environment or a .env file."""
        actor = self.actors.get(actor_label)
        if actor is None:
            raise InventoryLoadError(f"unknown actor label: {actor_label}")
        if actor.credential_source is None:
            return {}

        source = actor.credential_source
        value = self._env.get(source) if self._env is not None else None
        if value is None:
            value = os.environ.get(source)
        if value is None:
            for env_file in self._env_files:
                value = _read_dotenv_value(env_file, source)
                if value is not None:
                    break
        if value is None:
            raise InventoryLoadError(
                f"credential source environment variable is missing: {source}"
            )
        return {source: value}


def _decode_jwt_payload(token: str) -> dict[str, Any] | None:
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        payload_bytes = base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4))
        payload = json.loads(payload_bytes.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    return payload if isinstance(payload, dict) else None


def _read_dotenv_value(path: Path, name: str) -> str | None:
    if not path.is_file():
        return None
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, value = stripped.split("=", 1)
        if key.strip() == name:
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
                value = value[1:-1]
            return value
    return None


_TOP_LEVEL_KEYS = {"hosts", "actors", "seed_objects"}
_ACTOR_KEYS = {"label", "role", "tenant", "credential_source", "identifiers"}
_SECRET_KEY_RE = re.compile(
    r"(password|passwd|secret|(?:api[_-]?key)|authorization|bearer|(?:^|[_-])token(?:$|[_-]))",
    re.IGNORECASE,
)


def _secret_scan(value: Any, location: str = "inventory") -> None:
    if isinstance(value, Mapping):
        for key, child in value.items():
            key_text = str(key).strip()
            normalized = re.sub(r"[-]", "_", key_text).lower()
            if _SECRET_KEY_RE.search(normalized):
                raise InventoryLoadError(
                    f"inline secret is not allowed at {location}.{key_text}"
                )
            _secret_scan(child, f"{location}.{key_text}")
    elif isinstance(value, list):
        for index, child in enumerate(value):
            _secret_scan(child, f"{location}[{index}]")


def _normalize_identifier_values(identifier_data: Any) -> tuple[
    tuple[str, ...], dict[str, tuple[str, ...]]
]:
    values: list[str] = []
    claims: dict[str, tuple[str, ...]] = {}
    if isinstance(identifier_data, Mapping):
        for claim_name, claim_value in identifier_data.items():
            claim = str(claim_name)
            items = claim_value if isinstance(claim_value, (list, tuple, set)) else [claim_value]
            normalized = tuple(str(item) for item in items if item is not None)
            if normalized:
                claims[claim] = normalized
                values.extend(normalized)
    elif isinstance(identifier_data, (list, tuple, set)):
        values.extend(str(item) for item in identifier_data if item is not None)
    elif identifier_data is not None:
        values.append(str(identifier_data))
    return tuple(dict.fromkeys(values)), {
        claim: tuple(dict.fromkeys(items)) for claim, items in claims.items()
    }


def load_inventory(
    path: Path,
    *,
    env: Mapping[str, str] | None = None,
) -> Inventory:
    """Load a strict inventory YAML document.

    Schema: top-level ``hosts`` (list), ``actors`` (list of
    label/role/tenant/credential_source/identifiers), and optional
    ``seed_objects`` (list). Identifier values may use claim names, for example
    ``identifiers: {sub: actor-amy, username: amy, user_id: 3}``.
    The top-level ``anonymous`` actor is always present. Credentials are never
    read until ``get_credentials`` and only environment names are configured.
    """
    try:
        with path.open("r", encoding="utf-8") as handle:
            raw = yaml.safe_load(handle)
    except (OSError, yaml.YAMLError) as exc:
        raise InventoryLoadError(f"could not load inventory: {path}") from exc
    if not isinstance(raw, Mapping):
        raise InventoryLoadError("inventory document must be a mapping")

    unknown_top = set(raw) - _TOP_LEVEL_KEYS
    if unknown_top:
        raise InventoryLoadError(
            "unknown inventory keys: " + ", ".join(sorted(str(key) for key in unknown_top))
        )
    _secret_scan(raw)

    hosts_raw = raw.get("hosts", [])
    if not isinstance(hosts_raw, list) or not all(isinstance(host, str) for host in hosts_raw):
        raise InventoryLoadError("hosts must be a list of strings")

    actors_raw = raw.get("actors", [])
    if not isinstance(actors_raw, list):
        raise InventoryLoadError("actors must be a list")

    actors: dict[str, ActorConfig] = {}
    identifier_owner: dict[str, str] = {}
    for actor_raw in actors_raw:
        if not isinstance(actor_raw, Mapping):
            raise InventoryLoadError("each actor must be a mapping")
        unknown_actor = set(actor_raw) - _ACTOR_KEYS
        if unknown_actor:
            raise InventoryLoadError(
                "unknown actor keys: "
                + ", ".join(sorted(str(key) for key in unknown_actor))
            )
        label = actor_raw.get("label")
        if not isinstance(label, str) or not label.strip():
            raise InventoryLoadError("actor label must be a non-empty string")
        label = label.strip()
        if label in actors:
            raise InventoryLoadError(f"duplicate actor label: {label}")

        role = actor_raw.get("role")
        tenant = actor_raw.get("tenant")
        credential_source = actor_raw.get("credential_source")
        if role is not None and not isinstance(role, str):
            raise InventoryLoadError(f"invalid role for actor: {label}")
        if tenant is not None and not isinstance(tenant, str):
            raise InventoryLoadError(f"invalid tenant for actor: {label}")
        if credential_source is not None and not isinstance(credential_source, str):
            raise InventoryLoadError(f"invalid credential_source for actor: {label}")

        identifiers, identifier_claims = _normalize_identifier_values(
            actor_raw.get("identifiers", {})
        )
        for identifier in identifiers:
            owner = identifier_owner.get(identifier)
            if owner is not None and owner != label:
                raise InventoryLoadError(
                    f"conflicting identifier {identifier!r} for actors {owner} and {label}"
                )
            identifier_owner[identifier] = label

        actors[label] = ActorConfig(
            label=label,
            role=role,
            tenant=tenant,
            credential_source=credential_source,
            identifiers=identifiers,
            identifier_claims=identifier_claims,
        )

    if "anonymous" not in actors:
        actors["anonymous"] = ActorConfig(label="anonymous")

    seed_objects = raw.get("seed_objects", [])
    if not isinstance(seed_objects, list) or not all(
        isinstance(seed_object, dict) for seed_object in seed_objects
    ):
        raise InventoryLoadError("seed_objects must be a list of mappings")

    target_id = path.parent.name
    env_files: list[Path] = []
    for candidate in (Path.cwd() / ".env", path.parent / ".env"):
        if candidate not in env_files:
            env_files.append(candidate)

    return Inventory(
        target_id=target_id,
        hosts=tuple(hosts_raw),
        actors=actors,
        seed_objects=tuple(seed_objects),
        _env=env,
        _env_files=tuple(env_files),
    )
