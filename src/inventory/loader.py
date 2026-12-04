"""Load ``config/<target>/inventory.yaml`` and attribute requests to actors.

The inventory holds no secrets. It lists, per actor, identifiers (username,
user id, JWT ``sub``) and token *formats* (regexes) so the ingest stage and the
client can label traffic. Credentials themselves are named by environment
variable and read at use time. ``resolve_actor`` decodes tokens in memory only;
it attributes, it does not authenticate (JWT signatures are not verified).
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

from src.common.redaction import redact_log_text

ANONYMOUS = "anonymous"
UNKNOWN = "unknown"

MAX_FILE_BYTES = 256 * 1024
MAX_CREDENTIAL_LEN = 8192
MAX_PATTERN_LEN = 200

CREDENTIAL_SOURCES = {"login_flow", "env_var", "har_session"}
_LABEL = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")
_ENV_NAME = re.compile(r"^[A-Z_][A-Z0-9_]*$")
_FORBIDDEN_KEY = re.compile(
    r"^(password|passwd|secret|api_?key|authorization|cookie|access_token|"
    r"refresh_token|bearer|credentials?)$",
    re.IGNORECASE,
)
_TOP_KEYS = {"target_id", "hosts", "actors", "seed_objects"}
_HOST_KEYS = {"base_url", "allowed_paths"}
_ACTOR_KEYS = {
    "label", "role", "tenant", "credential_source", "identifiers",
    "token_patterns", "credential_env",
}
_SEED_KEYS = {"type", "id", "owner", "tenant"}
_API_KEY_HEADERS = ("x-api-key", "x-auth-token")
_DEFAULT_PORTS = {"http": 80, "https": 443}


def _norm(name: object) -> str:
    """Normalize a field name so ``ActorID``, ``actor_id`` and ``actor-id`` agree."""
    return re.sub(r"[^a-z0-9]", "", str(name).lower())


class InventoryError(ValueError):
    """The inventory file is invalid. Loading fails closed."""


class CredentialUnavailable(KeyError):
    """A declared credential is not set in the environment (never holds a value)."""


@dataclass(frozen=True)
class HostEntry:
    base_url: str
    allowed_paths: tuple[str, ...] = ("/",)

    @property
    def netloc(self) -> str:
        return urlsplit(self.base_url).netloc


@dataclass(frozen=True)
class Actor:
    label: str
    role: str | None = None
    tenant: str | None = None
    credential_source: str | None = None
    identifiers: Mapping[str, str] = field(default_factory=dict)
    token_patterns: tuple[str, ...] = ()
    credential_env: Mapping[str, str] = field(default_factory=dict)


class _UniqueKeyLoader(yaml.SafeLoader):
    """SafeLoader that rejects duplicate mapping keys."""

    def construct_mapping(self, node, deep=False):  # type: ignore[override]
        seen = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=deep)
            if key in seen:
                raise InventoryError(f"duplicate key in inventory: {key!r}")
            seen.add(key)
        return super().construct_mapping(node, deep=deep)


class Inventory:
    """Validated inventory with an actor index."""

    def __init__(
        self,
        target_id: str,
        hosts: tuple[HostEntry, ...],
        actors: tuple[Actor, ...],
        seed_objects: tuple[Mapping[str, str], ...] = (),
    ) -> None:
        self.target_id = target_id
        self.hosts = hosts
        self.seed_objects = seed_objects
        self._actors: dict[str, Actor] = {}
        self._identifiers: dict[tuple[str, str], str] = {}
        self._patterns: list[tuple[re.Pattern[str], str]] = []
        self._bound: dict[str, str] = {}  # sha256(credential) -> label; memory only
        seen_patterns: dict[str, str] = {}

        for actor in actors:
            if actor.label in self._actors:
                raise InventoryError(f"duplicate actor label: {actor.label}")
            self._actors[actor.label] = actor
            for key, value in actor.identifiers.items():
                owner = self._identifiers.setdefault((_norm(key), value), actor.label)
                if owner != actor.label:
                    raise InventoryError(
                        f"identifier {key}={value!r} claimed by both "
                        f"{owner!r} and {actor.label!r}"
                    )
            for pattern in actor.token_patterns:
                owner = seen_patterns.setdefault(pattern, actor.label)
                if owner != actor.label:
                    raise InventoryError(
                        f"token pattern {pattern!r} claimed by both "
                        f"{owner!r} and {actor.label!r}"
                    )
                self._patterns.append((re.compile(pattern), actor.label))

        if ANONYMOUS not in self._actors:
            self._actors[ANONYMOUS] = Actor(label=ANONYMOUS)
        for obj in seed_objects:
            owner = obj.get("owner")
            if owner is not None and owner not in self._actors:
                raise InventoryError(f"seed object owner is not an actor: {owner}")

    # ----------------------------------------------------------- accessors
    @property
    def actors(self) -> tuple[Actor, ...]:
        return tuple(self._actors.values())

    def actor(self, label: str) -> Actor:
        try:
            return self._actors[label]
        except KeyError:
            raise KeyError(f"unknown actor label: {label}") from None

    def in_scope_hosts(self) -> list[str]:
        """host[:port] values suitable for the allowlist's scope."""
        return sorted({host.netloc for host in self.hosts})

    def is_in_scope(self, scheme: str, netloc: str, path: str = "/") -> bool:
        """True if scheme/host/port and path fall under a declared host entry.

        Default ports are filled in (``https://h`` equals ``https://h:443``).
        """
        want = _host_key(scheme, netloc)
        if want is None:
            return False
        for entry in self.hosts:
            parts = urlsplit(entry.base_url)
            if _host_key(parts.scheme, parts.netloc) != want:
                continue
            for prefix in entry.allowed_paths:
                base = prefix.rstrip("/")
                if not base or path == base or path.startswith(base + "/"):
                    return True
        return False

    # ------------------------------------------------------------- secrets
    def get_secret(self, label: str, name: str, env: Mapping[str, str] | None = None) -> str:
        """Read a declared credential from the environment at use time.

        Nothing is cached. Errors name the variable, never a value.
        """
        actor = self.actor(label)
        var = actor.credential_env.get(name)
        if var is None:
            raise CredentialUnavailable(f"{label}: no credential_env entry {name!r}")
        value = (os.environ if env is None else env).get(var)
        if not value:
            raise CredentialUnavailable(f"{label}: environment variable {var} is not set")
        return value

    # ------------------------------------------------------------- bindings
    def bind_credential(self, credential: str, label: str) -> None:
        """Remember that an opaque credential belongs to ``label`` (this process only).

        For targets whose tokens carry no identity (random strings), the binding
        is learned from the login response. Only a SHA-256 digest is kept; it is
        never written to disk or logged. Rebinding to a different actor fails.
        """
        if label == ANONYMOUS or label not in self._actors:
            raise InventoryError(f"cannot bind a credential to {label!r}")
        if not credential or len(credential) > MAX_CREDENTIAL_LEN:
            raise InventoryError("credential empty or too long")
        digest = hashlib.sha256(credential.encode("utf-8")).hexdigest()
        owner = self._bound.setdefault(digest, label)
        if owner != label:
            raise InventoryError("credential already bound to a different actor")

    def forget_bindings(self) -> None:
        self._bound.clear()

    def match_fields(self, fields: Mapping[str, Any]) -> str | None:
        """Label whose identifiers appear in ``fields`` (e.g. a login response).

        Field names are compared loosely (``ActorID`` == ``actor_id``). Returns
        ``None`` unless exactly one actor matches.
        """
        labels: set[str] = set()
        for key, value in fields.items():
            if isinstance(value, bool) or not isinstance(value, (str, int)):
                continue
            labels |= self._match_identifier(str(key), str(value))
        return next(iter(labels)) if len(labels) == 1 else None

    # ---------------------------------------------------------- resolution
    def resolve_actor(self, source: Mapping[str, Any] | str | None) -> str:
        """Return an actor label, ``anonymous`` or ``unknown``.

        ``source`` is a header mapping or a bare token string. No credential
        means ``anonymous``. A credential that matches no actor, or more than
        one, means ``unknown``. Never raises on malformed input; never returns
        or logs the credential.
        """
        try:
            credentials, basic_users = _extract_credentials(source)
        except Exception:
            return UNKNOWN
        if not credentials and not basic_users:
            return ANONYMOUS

        labels: set[str] = set()
        for user in basic_users:
            found = self._match_identifier("username", user)
            if len(found) != 1:
                return UNKNOWN
            labels |= found
        for credential in credentials:
            found = self._match_credential(credential)
            if len(found) != 1:
                return UNKNOWN
            labels |= found
        return next(iter(labels)) if len(labels) == 1 else UNKNOWN

    def _match_identifier(self, key: str, value: str) -> set[str]:
        label = self._identifiers.get((_norm(key), value))
        return {label} if label else set()

    def _match_credential(self, credential: str) -> set[str]:
        found: set[str] = set()
        bound = self._bound.get(hashlib.sha256(credential.encode("utf-8")).hexdigest())
        if bound:
            found.add(bound)
        for pattern, label in self._patterns:
            if pattern.fullmatch(credential):
                found.add(label)
        claims = _jwt_claims(credential)
        for name, value in claims.items():
            found |= self._match_identifier(name, value)
            if name == "sub":
                found |= self._match_identifier("jwt_sub", value)
        return found


# ---------------------------------------------------------------- helpers
def _extract_credentials(source: Mapping[str, Any] | str | None) -> tuple[list[str], list[str]]:
    """Return (opaque credentials, basic-auth usernames). Values stay in memory."""
    if source is None:
        return [], []
    if isinstance(source, str):
        token = source.strip()
        if token.lower().startswith("bearer "):
            token = token[7:].strip()
        return ([token] if token else []), []
    headers = {str(k).lower(): v for k, v in source.items()}
    credentials: list[str] = []
    basic_users: list[str] = []
    auth = str(headers.get("authorization", "") or "").strip()
    if auth:
        scheme, _, rest = auth.partition(" ")
        rest = rest.strip()
        if scheme.lower() == "bearer" and rest:
            credentials.append(rest)
        elif scheme.lower() == "basic" and rest:
            try:
                decoded = base64.b64decode(rest, validate=True).decode("utf-8")
            except (binascii.Error, UnicodeError):
                credentials.append(auth)  # present but unreadable: unknown
            else:
                basic_users.append(decoded.partition(":")[0])
        else:
            credentials.append(auth)
    for name in _API_KEY_HEADERS:
        value = str(headers.get(name, "") or "").strip()
        if value:
            credentials.append(value)
    for value in credentials:
        if len(value) > MAX_CREDENTIAL_LEN:
            raise ValueError("credential too long")
    return credentials, basic_users


def _host_key(scheme: str, netloc: str) -> tuple[str, int | None] | None:
    try:
        parts = urlsplit(f"{scheme.lower()}://{netloc}")
        host = (parts.hostname or "").lower().rstrip(".")
        port = parts.port or _DEFAULT_PORTS.get(parts.scheme)
    except ValueError:
        return None
    return (host, port) if host else None


def _jwt_claims(token: str) -> dict[str, str]:
    """Decode JWT payload claims in memory (no verification). {} if not a JWT."""
    parts = token.split(".")
    if len(parts) != 3 or not all(parts[:2]):
        return {}
    try:
        payload = parts[1] + "=" * (-len(parts[1]) % 4)
        data = json.loads(base64.urlsafe_b64decode(payload))
    except (binascii.Error, UnicodeError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {
        str(k): str(v)
        for k, v in data.items()
        if isinstance(v, (str, int)) and not isinstance(v, bool)
    }


# ----------------------------------------------------------------- loading
def load_inventory(path: str | Path, *, expected_target: str | None = None) -> Inventory:
    """Load and validate an inventory file. Fails closed with ``InventoryError``."""
    file = Path(path)
    if not file.is_file():
        raise InventoryError(f"inventory not found: {file}")
    if file.stat().st_size > MAX_FILE_BYTES:
        raise InventoryError(f"inventory too large (> {MAX_FILE_BYTES} bytes)")
    try:
        raw = yaml.load(file.read_text(encoding="utf-8"), Loader=_UniqueKeyLoader)
    except (OSError, UnicodeError, yaml.YAMLError) as exc:
        raise InventoryError(f"cannot read inventory {file}: {exc}") from exc
    if not isinstance(raw, dict):
        raise InventoryError("inventory root must be a mapping")
    return _build(raw, expected_target)


def _build(raw: dict[str, Any], expected_target: str | None) -> Inventory:
    _reject_unknown(raw, _TOP_KEYS, "inventory")
    _reject_secrets(raw)

    target_id = raw.get("target_id")
    if not isinstance(target_id, str) or not target_id:
        raise InventoryError("target_id is required")
    if expected_target is not None and target_id != expected_target:
        raise InventoryError(f"target_id {target_id!r} does not match {expected_target!r}")

    hosts = tuple(_host(h) for h in _list(raw, "hosts", required=True))
    if not hosts:
        raise InventoryError("hosts must be a non-empty list")
    actors = tuple(_actor(a) for a in _list(raw, "actors", required=True))
    seeds = tuple(_seed(s) for s in _list(raw, "seed_objects"))
    return Inventory(target_id, hosts, actors, seeds)


def _list(raw: Mapping[str, Any], key: str, *, required: bool = False) -> list[Any]:
    value = raw.get(key)
    if value is None:
        if required:
            raise InventoryError(f"{key} is required")
        return []
    if not isinstance(value, list):
        raise InventoryError(f"{key} must be a list")
    return value


def _reject_unknown(mapping: Mapping[str, Any], allowed: set[str], where: str) -> None:
    extra = set(mapping) - allowed
    if extra:
        raise InventoryError(f"unknown key(s) in {where}: {sorted(map(str, extra))}")


def _reject_secrets(node: Any, path: str = "inventory") -> None:
    """Refuse credential-looking keys or values anywhere except credential_env."""
    if isinstance(node, Mapping):
        for key, value in node.items():
            if key == "credential_env":
                continue  # names of environment variables; validated separately
            if isinstance(key, str) and _FORBIDDEN_KEY.match(key):
                raise InventoryError(f"secret-like key {key!r} at {path}; use credential_env")
            _reject_secrets(value, f"{path}.{key}")
    elif isinstance(node, list):
        for index, item in enumerate(node):
            _reject_secrets(item, f"{path}[{index}]")
    elif isinstance(node, str) and redact_log_text(node) != node:
        raise InventoryError(f"secret-like value at {path}")


def _host(raw: Any) -> HostEntry:
    if not isinstance(raw, dict):
        raise InventoryError("each host must be a mapping")
    _reject_unknown(raw, _HOST_KEYS, "host")
    url = raw.get("base_url")
    parts = urlsplit(url) if isinstance(url, str) else None
    if not parts or parts.scheme not in {"http", "https"} or not parts.hostname:
        raise InventoryError(f"invalid host base_url: {url!r}")
    if parts.username or parts.password:
        raise InventoryError("host base_url must not contain userinfo")
    paths = raw.get("allowed_paths", ["/"])
    if (
        not isinstance(paths, list)
        or not paths
        or not all(isinstance(p, str) and p.startswith("/") for p in paths)
    ):
        raise InventoryError("allowed_paths must be a non-empty list of paths starting with '/'")
    return HostEntry(base_url=url.rstrip("/"), allowed_paths=tuple(paths))


def _actor(raw: Any) -> Actor:
    if not isinstance(raw, dict):
        raise InventoryError("each actor must be a mapping")
    _reject_unknown(raw, _ACTOR_KEYS, "actor")
    label = raw.get("label")
    if not isinstance(label, str) or not _LABEL.match(label):
        raise InventoryError(f"invalid actor label: {label!r}")
    if label == UNKNOWN:
        raise InventoryError("'unknown' is a reserved actor label")

    if label == ANONYMOUS:
        extra = set(raw) - {"label", "role", "tenant"}
        if extra:
            raise InventoryError("anonymous cannot carry credentials or identifiers")
        return Actor(label=label, role=_opt(raw, "role"), tenant=_opt(raw, "tenant"))

    source = raw.get("credential_source")
    if source not in CREDENTIAL_SOURCES:
        raise InventoryError(
            f"actor {label}: credential_source must be one of {sorted(CREDENTIAL_SOURCES)}"
        )
    identifiers = raw.get("identifiers") or {}
    if not isinstance(identifiers, dict) or not all(
        isinstance(k, str) and isinstance(v, (str, int)) and not isinstance(v, bool)
        for k, v in identifiers.items()
    ):
        raise InventoryError(f"actor {label}: identifiers must map names to scalar values")
    patterns = raw.get("token_patterns") or []
    if not isinstance(patterns, list) or not all(isinstance(p, str) for p in patterns):
        raise InventoryError(f"actor {label}: token_patterns must be a list of regex strings")
    for pattern in patterns:
        if not pattern or len(pattern) > MAX_PATTERN_LEN:
            raise InventoryError(f"actor {label}: token pattern empty or too long")
        try:
            re.compile(pattern)
        except re.error as exc:
            raise InventoryError(f"actor {label}: bad token pattern: {exc}") from exc
    env = raw.get("credential_env") or {}
    if not isinstance(env, dict) or not all(
        isinstance(k, str) and isinstance(v, str) and _ENV_NAME.match(v) for k, v in env.items()
    ):
        raise InventoryError(f"actor {label}: credential_env must map names to ENV_VAR names")
    if source == "env_var" and not env:
        raise InventoryError(f"actor {label}: credential_source env_var needs credential_env")
    if not identifiers and not patterns:
        raise InventoryError(f"actor {label}: needs identifiers or token_patterns to be resolvable")

    return Actor(
        label=label,
        role=_opt(raw, "role"),
        tenant=_opt(raw, "tenant"),
        credential_source=source,
        identifiers={k: str(v) for k, v in identifiers.items()},
        token_patterns=tuple(patterns),
        credential_env=dict(env),
    )


def _seed(raw: Any) -> dict[str, str]:
    if not isinstance(raw, dict):
        raise InventoryError("each seed object must be a mapping")
    _reject_unknown(raw, _SEED_KEYS, "seed object")
    if not raw.get("type") or raw.get("id") is None:
        raise InventoryError("seed object needs type and id")
    return {k: str(v) for k, v in raw.items()}


def _opt(raw: Mapping[str, Any], key: str) -> str | None:
    value = raw.get(key)
    if value is None:
        return None
    if not isinstance(value, str) or not value:
        raise InventoryError(f"{key} must be a non-empty string")
    return value
