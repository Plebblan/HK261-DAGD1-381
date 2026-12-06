"""Effect footprint computation, normalized hashing, and block hashing."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class EffectFootprint:
    """Before/after effect evidence summary for an operation execution."""

    operation_id: str
    before_hash: str | None = None
    after_hash: str | None = None
    normalized_hash: str | None = None
    block_hashes: dict[str, str] = field(default_factory=dict)
    changed_fields: tuple[str, ...] = ()


def normalized_hash(payload: Any, *, version: str = "v1") -> str:
    """Compute a deterministic hash after normalizing volatile fields (preserving ownership/tenant/state)."""
    raise NotImplementedError("normalized_hash is not implemented yet.")


def compute_footprint(
    *,
    operation_id: str,
    before_payload: Any,
    after_payload: Any,
) -> EffectFootprint:
    """Compare before/after state payloads to produce an EffectFootprint."""
    raise NotImplementedError("compute_footprint is not implemented yet.")
