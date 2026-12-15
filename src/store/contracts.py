"""Frozen output contracts 1.0.0 (DR41): versions, closed vocabularies, ids, validation.

The JSON Schemas in ``docs/Contracts`` are normative for the exported files
(README §3-§6). This module is the only place the store reads them.
"""

from __future__ import annotations

import hashlib
import json
from functools import lru_cache
from pathlib import Path
from typing import Any, Mapping

CONTRACTS_DIR = Path(__file__).resolve().parents[2] / "docs" / "Contracts"

# README §4 `contracts`; registry and model are provisional 0.x (README §8).
CONTRACT_VERSIONS: dict[str, str] = {
    "bundle": "1.1.0",   # 1.1.0: run abort + control_summary (DR43, Q-55)
    "run": "1.1.0",
    "event": "1.0.0",
    "finding": "1.0.0",
    "vocab": "1.1.0",
    "registry": "0.1.0",
    "model": "0.1.0",
    "families_schema": "0.1",
}

# vocab-1.1.0.yaml `closed` lists used by the store (unchanged from 1.0.0).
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

# Counters only the planning and probe stages can know (README §4 `counts`).
RUN_COUNTER_KEYS = frozenset({
    "skipped_by_config",
    "unplanted_operations",
    "actor_unavailable",
    *(f"expectation_missing_by_oracle.{name}" for name in ORACLE_TYPES),
})


class ContractViolation(ValueError):
    """An object does not satisfy its frozen contract."""


def action_id(sequence_id: str, step_idx: int) -> str:
    """Q-44: ``<sequence_id>:<step_idx>``, identical across replays."""
    return f"{sequence_id}:{step_idx}"


def finding_id(run_id: str, event_id: str, finding_class: str, secondary_class: str | None) -> str:
    """README §6.1: deterministic from (run_id, event_id, finding_class, secondary_class)."""
    key = json.dumps([run_id, event_id, finding_class, secondary_class], separators=(",", ":"))
    return "f-" + hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]


@lru_cache(maxsize=None)
def _validator(kind: str, version: str) -> Any:
    try:
        from jsonschema import Draft202012Validator
    except ImportError as exc:  # pragma: no cover - dependency declared in pyproject
        raise RuntimeError("jsonschema is required to validate contract exports") from exc
    path = CONTRACTS_DIR / f"{kind}-{version}.schema.json"
    schema = json.loads(path.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def validate(kind: str, record: Mapping[str, Any], *, version: str | None = None) -> None:
    """Raise :class:`ContractViolation` listing every schema error of ``record``.

    ``version`` defaults to the version in force (``CONTRACT_VERSIONS``).
    """
    version = version or CONTRACT_VERSIONS[kind]
    errors = sorted(_validator(kind, version).iter_errors(record), key=lambda error: list(error.absolute_path))
    if errors:
        label = record.get(f"{kind}_id") or record.get("run_id") or "?"
        details = "; ".join(f"{'/'.join(map(str, error.absolute_path)) or '<root>'}: {error.message}" for error in errors[:10])
        raise ContractViolation(f"{kind} {label} violates {kind} {version}: {details}")
