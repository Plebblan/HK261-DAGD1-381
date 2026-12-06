"""Stage d: Bounded root-to-terminal operation flow enumeration."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Sequence

from src.spec.analyzer.classify import OperationRecord
from src.spec.analyzer.deps import DependencyEdge


@dataclass(frozen=True)
class OperationFlow:
    """Deduplicated operation sequence from root to terminal operation."""

    flow_id: str
    operations: tuple[str, ...]
    status: str = "candidate"
    source: str = "analyzer"
    metadata: dict[str, Any] = field(default_factory=dict)


def enumerate_flows(
    operations: Sequence[OperationRecord],
    deps: Sequence[DependencyEdge],
    *,
    max_paths: int = 100,
) -> list[OperationFlow]:
    """Enumerate deterministic, deduplicated operation flows up to max_paths."""
    raise NotImplementedError("enumerate_flows is not implemented yet.")
