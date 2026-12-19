"""Inventory loader for hosts, actors, their sessions, the ``auth`` block, and token-to-actor resolution.

Implements inventory contract 1.0.0 (draft). A session's
secret is either written in the inventory (``password`` or ``token``, lab
targets only) or referenced (``env:NAME``, ``dotenv:NAME``, ``login_flow``).
Values are never repr-ed; every literal value is registered with
``src.common.redaction`` so it is masked in events, metadata, logs and exports,
and :meth:`Inventory.redacted_view` is the only form that may be hashed or shown
to a model.
"""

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

from src.common.redaction import register_secret_values


class InventoryLoadError(ValueError):
    """Raised when an inventory configuration is invalid or contains inline secrets."""


@dataclass(frozen=True)
class SessionConfig:
    """One session of an actor. Exactly one of ``credential``, ``password``, ``token`` is set."""

    session_id: str
    credential: str | None = None                          # env:NAME | dotenv:NAME | login_flow
    password: str | None = field(default=None, repr=False)   # literal; logs in with the auth block
    token: str | None = field(default=None, repr=False)      # literal; injected as is

    @property
    def kind(self) -> str:
        """``password`` | ``token`` | ``login_flow`` | ``reference``."""
        if self.password is not None:
            return "password"
        if self.token is not None:
            return "token"
        return "login_flow" if self.credential == "login_flow" else "reference"


@dataclass(frozen=True)
class AuthConfig:
    """How sessions log in. Placeholders only, never secrets."""

    login_operation: str                  # operation id of the login request
    token_from: str                       # JSON path ($...) or set-cookie:<name>
    body: dict[str, Any] = field(default_factory=dict)   # login body with {secret} / {identifier.<claim>} placeholders
    inject: str | None = None             # None = from OpenAPI securitySchemes
    refresh_operation: str | None = None  # None = log in again
    refresh_interval_s: float | None = None   # None = from the JWT exp

    @property
    def operations(self) -> frozenset[str]:
        """The operations the send policy's ``auth`` stage may send."""
        return frozenset(op for op in (self.login_operation, self.refresh_operation) if op)


@dataclass(frozen=True)
class ActorConfig:
    """Configured actor definition without persisted secret values."""

    label: str
    role: str | None = None
    tenant: str | None = None
    sessions: tuple[SessionConfig, ...] = ()
    identifiers: tuple[str, ...] = ()        # every identifier value of the actor, deduplicated
    identifier_claims: dict[str, tuple[str, ...]] = field(default_factory=dict)   # claim name -> values, e.g. sub, username
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class Inventory:
    """In-memory target inventory used by ingest, client, and planting."""

    target_id: str                           # name of the inventory's folder
    hosts: tuple[str, ...] = ()
    actors: dict[str, ActorConfig] = field(default_factory=dict)   # label -> actor; always has "anonymous"
    seed_objects: tuple[dict[str, Any], ...] = ()                  # objects known to exist before the run
    auth: AuthConfig | None = None
    _env: Mapping[str, str] | None = field(default=None, repr=False, compare=False)            # read before os.environ; tests
    _env_files: tuple[Path, ...] = field(default_factory=tuple, repr=False, compare=False)     # .env files, in lookup order
    _bound_token_hashes: dict[str, str] = field(default_factory=dict, repr=False, compare=False)   # SHA-256 of token -> actor label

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

    def auth_operations(self) -> frozenset[str]:
        """Login and refresh operations, for ``may_send(..., stage="auth")``; empty without ``auth``."""
        return self.auth.operations if self.auth is not None else frozenset()

    def get_session(self, actor_label: str, session_id: str | None = None) -> SessionConfig | None:
        """Return the named session of an actor (the first one when ``session_id`` is None)."""
        actor = self.actors.get(actor_label)
        if actor is None:
            raise InventoryLoadError(f"unknown actor label: {actor_label}")
        if not actor.sessions:
            return None
        if session_id is None:
            return actor.sessions[0]
        for session in actor.sessions:
            if session.session_id == session_id:
                return session
        raise InventoryLoadError(f"unknown session {session_id!r} for actor {actor_label}")

    def get_credentials(self, actor_label: str, session_id: str | None = None) -> dict[str, str]:
        """Return a session's secret: ``{"password": v}``, ``{"token": v}`` or ``{NAME: v}``.

        A literal ``password`` or ``token`` is returned as written. ``env:NAME``
        reads the environment, ``dotenv:NAME`` the ``.env`` files (working
        directory, then the inventory's folder); a resolved value is registered
        for redaction. ``login_flow`` and an actor without sessions return
        ``{}``: the session module logs in with the ``auth`` block.
        """
        session = self.get_session(actor_label, session_id)
        if session is None or session.kind == "login_flow":
            return {}
        if session.kind == "password":
            return {"password": session.password}
        if session.kind == "token":
            return {"token": session.token}
        kind, name = session.credential.split(":", 1)
        value: str | None = None
        if kind == "env":
            value = self._env.get(name) if self._env is not None else None
            if value is None:
                value = os.environ.get(name)
        else:
            for env_file in self._env_files:
                value = _read_dotenv_value(env_file, name)
                if value is not None:
                    break
        if value is None:
            where = "environment variable" if kind == "env" else ".env entry"
            raise InventoryLoadError(f"credential {where} is missing: {name}")
        register_secret_values([value])
        return {name: value}

    def secret_values(self) -> tuple[str, ...]:
        """Every literal secret written in the inventory (for redaction registries)."""
        return tuple(
            value
            for actor in self.actors.values()
            for session in actor.sessions
            for value in (session.password, session.token)
            if value is not None
        )

    def redacted_view(self) -> dict[str, Any]:
        """The parsed inventory with every literal secret replaced by ``[REDACTED]``.

        The only form that may be hashed (``inventory_hash``), stored, exported
        or put in a model prompt.
        """
        def session_view(session: SessionConfig) -> dict[str, Any]:
            """A session with its literal secret masked."""
            view: dict[str, Any] = {"session_id": session.session_id}
            if session.credential is not None:
                view["credential"] = session.credential
            if session.password is not None:
                view["password"] = "[REDACTED]"
            if session.token is not None:
                view["token"] = "[REDACTED]"
            return view

        auth = None
        if self.auth is not None:
            auth = {
                "login_operation": self.auth.login_operation,
                "token_from": self.auth.token_from,
                "body": self.auth.body,
                "inject": self.auth.inject,
                "refresh_operation": self.auth.refresh_operation,
                "refresh_interval_s": self.auth.refresh_interval_s,
            }
        return {
            "target_id": self.target_id,
            "hosts": list(self.hosts),
            "actors": [
                {
                    "label": actor.label,
                    "role": actor.role,
                    "tenant": actor.tenant,
                    "identifiers": dict(actor.identifier_claims) or list(actor.identifiers),
                    "sessions": [session_view(session) for session in actor.sessions],
                }
                for actor in self.actors.values()
            ],
            "seed_objects": list(self.seed_objects),
            "auth": auth,
        }


def _decode_jwt_payload(token: str) -> dict[str, Any] | None:
    """JWT claims without verifying the signature; None when the token is not a JWT."""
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
    """Value of ``name`` in a ``.env`` file, surrounding quotes removed; None when absent."""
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


# Keys allowed at each level of the document; any other key is refused.
_TOP_LEVEL_KEYS = {"hosts", "actors", "seed_objects", "auth"}
_ACTOR_KEYS = {"label", "role", "tenant", "sessions", "credential_source", "identifiers"}
_SESSION_KEYS = {"session_id", "credential", "password", "token"}
_SESSION_SECRET_KEYS = {"password", "token"}           # the only keys that may hold a literal secret
_SESSION_LOCATION_RE = re.compile(r"^inventory\.actors\[\d+\]\.sessions\[\d+\]$")   # where they may appear
_AUTH_KEYS = {"login_operation", "body", "token_from", "inject", "refresh_operation", "refresh_interval_s"}
_CREDENTIAL_RE = re.compile(r"^(env|dotenv):[A-Z_][A-Z0-9_]*$")
_BARE_CREDENTIAL_RE = re.compile(r"^[A-Z_][A-Z0-9_]*$")   # deprecated form of env:NAME
_TOKEN_FROM_RE = re.compile(r"^(\$\S*|set-cookie:\S+)$")
_INJECT_RE = re.compile(r"^(bearer|cookie:\S+|header:\S+)$")
_PLACEHOLDER_RE = re.compile(r"\{([^{}]*)\}")                                      # {name} in an auth body value
_ALLOWED_PLACEHOLDER_RE = re.compile(r"^(secret|identifier\.[A-Za-z0-9_]+)$")
# Key names that suggest a secret value.
_SECRET_KEY_RE = re.compile(
    r"(password|passwd|secret|(?:api[_-]?key)|authorization|bearer|(?:^|[_-])token(?:$|[_-]))",
    re.IGNORECASE,
)


def _secret_scan(value: Any, location: str = "inventory") -> None:
    """Refuse any secret-named key outside a session's ``password`` or ``token``."""
    if isinstance(value, Mapping):
        for key, child in value.items():
            key_text = str(key).strip()
            normalized = re.sub(r"[-]", "_", key_text).lower()
            if key_text in _SESSION_SECRET_KEYS and _SESSION_LOCATION_RE.match(location):
                continue   # a session's own password or token: allowed, checked in _parse_sessions
            if _SECRET_KEY_RE.search(normalized):
                raise InventoryLoadError(
                    f"inline secret is not allowed at {location}.{key_text}: "
                    "secrets go only in a session's password or token"
                )
            _secret_scan(child, f"{location}.{key_text}")
    elif isinstance(value, list):
        for index, child in enumerate(value):
            _secret_scan(child, f"{location}[{index}]")


def _normalize_credential(value: Any, label: str) -> str:
    """A credential reference in its canonical form: ``env:NAME``, ``dotenv:NAME`` or ``login_flow``."""
    if value == "login_flow":
        return "login_flow"
    if isinstance(value, str) and _CREDENTIAL_RE.match(value):
        return value
    if isinstance(value, str) and _BARE_CREDENTIAL_RE.match(value):
        return f"env:{value}"      # deprecated bare NAME
    raise InventoryLoadError(
        f"invalid credential reference for actor {label}: use env:NAME, dotenv:NAME or login_flow"
    )


def _parse_sessions(actor_raw: Mapping[str, Any], label: str) -> tuple[SessionConfig, ...]:
    """Sessions of an actor from ``sessions`` or the deprecated ``credential_source``."""
    if "sessions" in actor_raw and "credential_source" in actor_raw:
        raise InventoryLoadError(f"actor {label}: use sessions or credential_source, not both")
    if "credential_source" in actor_raw:
        source = actor_raw["credential_source"]
        if source is None:
            return ()
        return (SessionConfig(f"{label}-1", _normalize_credential(source, label)),)
    sessions_raw = actor_raw.get("sessions")
    if sessions_raw is None:
        return ()
    if not isinstance(sessions_raw, list) or not sessions_raw:
        raise InventoryLoadError(f"sessions of actor {label} must be a non-empty list")
    sessions: list[SessionConfig] = []
    seen: set[str] = set()
    for session_raw in sessions_raw:
        if not isinstance(session_raw, Mapping):
            raise InventoryLoadError(f"each session of actor {label} must be a mapping")
        unknown = set(session_raw) - _SESSION_KEYS
        if unknown:
            raise InventoryLoadError(
                f"unknown session keys for actor {label}: " + ", ".join(sorted(map(str, unknown)))
            )
        session_id = session_raw.get("session_id")
        if not isinstance(session_id, str) or not session_id.strip():
            raise InventoryLoadError(f"session_id of actor {label} must be a non-empty string")
        session_id = session_id.strip()
        if session_id in seen:
            raise InventoryLoadError(f"duplicate session_id {session_id!r} for actor {label}")
        seen.add(session_id)
        given = [key for key in ("credential", "password", "token") if key in session_raw]
        if len(given) != 1:
            raise InventoryLoadError(
                f"session {session_id} of actor {label} needs exactly one of credential, password, token"
            )
        if given[0] == "credential":
            sessions.append(SessionConfig(session_id, credential=_normalize_credential(session_raw["credential"], label)))
            continue
        value = session_raw[given[0]]
        if not isinstance(value, str) or not value:
            raise InventoryLoadError(f"{given[0]} of session {session_id} (actor {label}) must be a non-empty string")
        sessions.append(SessionConfig(session_id, **{given[0]: value}))
    return tuple(sessions)


def _check_auth_body(value: Any, location: str, secret_key: bool = False) -> None:
    """Body values may hold literals and placeholders; a secret-named key must hold a placeholder."""
    if isinstance(value, Mapping):
        for key, child in value.items():
            key_text = str(key).strip()
            normalized = re.sub(r"[-]", "_", key_text).lower()
            _check_auth_body(child, f"{location}.{key_text}", bool(_SECRET_KEY_RE.search(normalized)))
        return
    if isinstance(value, list):
        for index, child in enumerate(value):
            _check_auth_body(child, f"{location}[{index}]", secret_key)
        return
    placeholders = _PLACEHOLDER_RE.findall(value) if isinstance(value, str) else []
    for placeholder in placeholders:
        if not _ALLOWED_PLACEHOLDER_RE.match(placeholder):
            raise InventoryLoadError(
                f"unknown placeholder {{{placeholder}}} at {location}: use {{secret}} or {{identifier.<claim>}}"
            )
    if secret_key and not placeholders:
        raise InventoryLoadError(f"inline secret is not allowed at {location}: use {{secret}}")


def _parse_auth(auth_raw: Any) -> AuthConfig | None:
    """Validated ``auth`` block; None when absent. ``x-`` keys are ignored."""
    if auth_raw is None:
        return None
    if not isinstance(auth_raw, Mapping):
        raise InventoryLoadError("auth must be a mapping")
    unknown = {key for key in auth_raw if not str(key).startswith("x-")} - _AUTH_KEYS
    if unknown:
        raise InventoryLoadError("unknown auth keys: " + ", ".join(sorted(map(str, unknown))))
    login_operation = auth_raw.get("login_operation")
    if not isinstance(login_operation, str) or not login_operation.strip():
        raise InventoryLoadError("auth.login_operation must be a non-empty string")
    token_from = auth_raw.get("token_from")
    if not isinstance(token_from, str) or not _TOKEN_FROM_RE.match(token_from):
        raise InventoryLoadError("auth.token_from must be a JSON path ($...) or set-cookie:<name>")
    inject = auth_raw.get("inject")
    if inject is not None and (not isinstance(inject, str) or not _INJECT_RE.match(inject)):
        raise InventoryLoadError("auth.inject must be bearer, cookie:<name> or header:<name>")
    refresh_operation = auth_raw.get("refresh_operation")
    if refresh_operation is not None and (not isinstance(refresh_operation, str) or not refresh_operation.strip()):
        raise InventoryLoadError("auth.refresh_operation must be a non-empty string")
    interval = auth_raw.get("refresh_interval_s")
    if interval is not None and (isinstance(interval, bool) or not isinstance(interval, (int, float)) or interval <= 0):
        raise InventoryLoadError("auth.refresh_interval_s must be a positive number")
    body = auth_raw.get("body", {})
    if body is None:
        body = {}
    if not isinstance(body, Mapping):
        raise InventoryLoadError("auth.body must be a mapping")
    _check_auth_body(body, "auth.body")
    return AuthConfig(
        login_operation=login_operation.strip(),
        token_from=token_from,
        body=dict(body),
        inject=inject,
        refresh_operation=refresh_operation.strip() if refresh_operation else None,
        refresh_interval_s=float(interval) if interval is not None else None,
    )


def _normalize_identifier_values(identifier_data: Any) -> tuple[
    tuple[str, ...], dict[str, tuple[str, ...]]
]:
    """(all identifier values, claim name -> values) from a mapping, a list or one value."""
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
    label/role/tenant/identifiers/sessions), optional ``seed_objects`` (list)
    and optional ``auth``. Each session is ``session_id``
    plus exactly one of ``password`` (literal; logs in with ``auth``), ``token``
    (literal; injected as is) or ``credential`` (``env:NAME``, ``dotenv:NAME``
    or ``login_flow``, which needs ``auth``). Literal values are registered for
    redaction on load. The deprecated
    ``credential_source: NAME`` is read as one session ``<label>-1`` with
    ``env:NAME``. Identifier values may use claim names, for example
    ``identifiers: {sub: actor-amy, username: amy, user_id: 3}``.
    The ``anonymous`` actor is always present and may not have sessions, a role
    or a tenant. Credentials are never read until ``get_credentials``.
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
    # The auth block names its own fields (token_from, a password placeholder in
    # body); it is checked by _parse_auth instead of the key-name scan.
    _secret_scan({key: value for key, value in raw.items() if key != "auth"})
    auth = _parse_auth(raw.get("auth"))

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
        if role is not None and not isinstance(role, str):
            raise InventoryLoadError(f"invalid role for actor: {label}")
        if tenant is not None and not isinstance(tenant, str):
            raise InventoryLoadError(f"invalid tenant for actor: {label}")
        sessions = _parse_sessions(actor_raw, label)
        if label == "anonymous" and (sessions or role is not None or tenant is not None):
            raise InventoryLoadError("the anonymous actor may not have sessions, a role or a tenant")
        if auth is None and any(session.kind in ("login_flow", "password") for session in sessions):
            raise InventoryLoadError(
                f"actor {label} has a session that logs in (login_flow or password) but the inventory has no auth block"
            )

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
            sessions=sessions,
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

    inventory = Inventory(
        target_id=target_id,
        hosts=tuple(hosts_raw),
        actors=actors,
        seed_objects=tuple(seed_objects),
        auth=auth,
        _env=env,
        _env_files=tuple(env_files),
    )
    register_secret_values(inventory.secret_values())
    return inventory
