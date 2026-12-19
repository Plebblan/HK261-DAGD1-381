"""Frozen output contracts 1.x: versions, closed vocabularies, ids, validation.

The JSON Schemas in ``docs/Contracts`` are normative for the exported files.
This module is the only place the store reads them.

File names carry no version: ``<kind>.schema.json`` and
``vocab.yaml``. Each file states its version inside it (``$id`` or
``schema_version``); ``CONTRACT_VERSIONS`` pins what the store emits and the
loader refuses a file whose version differs from the pin.
"""

from __future__ import annotations

import hashlib
import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any, Mapping

# Folder holding the contract schemas and vocab.yaml.
CONTRACTS_DIR = Path(__file__).resolve().parents[2] / "docs" / "Contracts"

# Contract kind -> version the store emits; registry and model are provisional 0.x.
CONTRACT_VERSIONS: dict[str, str] = {
    "bundle": "1.2.0",   # version of the contract set as a whole
    "run": "1.1.1",
    "event": "1.0.1",
    "finding": "1.0.1",
    "vocab": "1.2.0",
    "registry": "0.1.0",
    "model": "0.1.0",
    "families_schema": "0.1",
}

# vocab.yaml `closed` lists used by the store (unchanged since 1.0.0).
ORIGINS = frozenset({"system", "crawler", "import"})
STEP_ROLES = frozenset({"prefix", "baseline", "attack", "readback", "nonexistent_id"})
GATEWAY_VERDICTS = frozenset({"forwarded", "blocked", "dry_run", "imported"})
ISOLATION_MODES = frozenset({"fresh_objects", "read_only"})
POLICY_SOURCES = frozenset({"inferred", "hybrid"})
RUN_STATUSES = frozenset({"ok", "degraded", "aborted"})
FINDING_CLASSES = frozenset({"primary", "secondary"})
VERDICTS = ("violation", "safe", "needs_review")
NO_VERDICT_REASONS = ("not_forwarded", "incomplete", "actor_unavailable", "invalid_request")
ORACLE_TYPES = ("differential_authorization", "property_policy_diff", "state_invariant")

# Counters only the planning and probe stages can know.
RUN_COUNTER_KEYS = frozenset({
    "skipped_by_config",
    "unplanted_operations",
    "actor_unavailable",
    *(f"expectation_missing_by_oracle.{name}" for name in ORACLE_TYPES),
})


class ContractViolation(ValueError):
    """An object does not satisfy its frozen contract."""


def action_id(sequence_id: str, step_idx: int) -> str:
    """``<sequence_id>:<step_idx>``, identical across replays."""
    return f"{sequence_id}:{step_idx}"


def finding_id(run_id: str, event_id: str, finding_class: str, secondary_class: str | None) -> str:
    """Deterministic finding id from (run_id, event_id, finding_class, secondary_class)."""
    key = json.dumps([run_id, event_id, finding_class, secondary_class], separators=(",", ":"))
    return "f-" + hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]


# A schema $id: urn:hk261:contracts:<kind>:<semver>.
_ID = re.compile(r"^urn:hk261:contracts:(?P<kind>[a-z_]+):(?P<version>\d+\.\d+\.\d+)$")


def schema_path(kind: str) -> Path:
    """Stable path of a contract schema; never contains a version."""
    return CONTRACTS_DIR / f"{kind}.schema.json"


def file_version(schema: Mapping[str, Any], kind: str) -> str:
    """The version a schema declares in its ``$id`` (``urn:hk261:contracts:<kind>:<semver>``)."""
    match = _ID.match(str(schema.get("$id", "")))
    if not match or match["kind"] != kind:
        raise ContractViolation(f"{schema_path(kind).name}: $id {schema.get('$id')!r} is not urn:hk261:contracts:{kind}:<version>")
    return match["version"]


@lru_cache(maxsize=None)
def _validator(kind: str) -> Any:
    """Cached JSON Schema validator for ``kind``; refuses a schema whose version differs from the pin."""
    try:
        from jsonschema import Draft202012Validator
    except ImportError as exc:  # pragma: no cover - dependency declared in pyproject
        raise RuntimeError("jsonschema is required to validate contract exports") from exc
    schema = json.loads(schema_path(kind).read_text(encoding="utf-8"))
    found, pinned = file_version(schema, kind), CONTRACT_VERSIONS[kind]
    if found != pinned:
        raise ContractViolation(
            f"{schema_path(kind).name} is {kind} {found} but contracts.py pins {pinned}; "
            "bump CONTRACT_VERSIONS with the file"
        )
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def validate(kind: str, record: Mapping[str, Any]) -> None:
    """Raise :class:`ContractViolation` listing every schema error of ``record``.

    Validates against the version in force (``CONTRACT_VERSIONS``). An older
    version is validated with the files at its git tag ``contracts-<version>``.
    """
    version = CONTRACT_VERSIONS[kind]
    errors = sorted(_validator(kind).iter_errors(record), key=lambda error: list(error.absolute_path))
    if errors:
        label = record.get(f"{kind}_id") or record.get("run_id") or "?"
        details = "; ".join(f"{'/'.join(map(str, error.absolute_path)) or '<root>'}: {error.message}" for error in errors[:10])
        raise ContractViolation(f"{kind} {label} violates {kind} {version}: {details}")
