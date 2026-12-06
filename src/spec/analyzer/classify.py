"""Stage a: Operation inventory and auth/business classification."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Sequence

from src.spec.loader import NormalizedSpec


@dataclass(frozen=True)
class OperationRecord:
    """Normalized operation record emitted to operations.json."""

    operation_id: str
    method: str
    path: str
    auth_required: bool = False
    params: tuple[str, ...] = ()
    schema_refs: tuple[str, ...] = ()
    op_class: str = "business"
    observed_in_har: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)


def classify_operations(
    spec: NormalizedSpec,
    events: Sequence[Any] = (),
) -> list[OperationRecord]:
    """Build deterministic operation inventory from NormalizedSpec and imported events."""
    raise NotImplementedError("classify_operations is not implemented yet.")
