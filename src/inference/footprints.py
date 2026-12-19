"""Effect footprint computation and normalized whole-response hashing."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class EffectFootprint:
    """Before/after effect evidence summary for an operation execution.

    Uses a normalized whole-response hash plus a flat path-level JSON diff.
    Ownership, tenant, and state fields are never masked.
    """

    operation_id: str
    before_hash: str | None = None           # normalized hash of the state read before the operation
    after_hash: str | None = None            # normalized hash of the state read after it
    changed_paths: tuple[str, ...] = ()      # JSON paths whose value differs between the two


def normalized_hash(payload: Any, *, version: str = "v1") -> str:
    """Compute a normalized whole-response hash without masking ownership, tenant, or state fields."""
    raise NotImplementedError("normalized_hash is not implemented yet.")


def compute_footprint(
    *,
    operation_id: str,
    before_payload: Any,
    after_payload: Any,
) -> EffectFootprint:
    """Compare before/after state payloads to produce an EffectFootprint."""
    raise NotImplementedError("compute_footprint is not implemented yet.")
