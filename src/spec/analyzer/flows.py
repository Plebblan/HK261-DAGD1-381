"""Stage d: observed and declared flows, and on-demand shortest prefix chains."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Sequence

from src.spec.analyzer.classify import OperationRecord
from src.spec.analyzer.deps import DependencyEdge


@dataclass(frozen=True)
class OperationFlow:
    """Deduplicated operation sequence from observed HAR traffic or declared workflows."""

    flow_id: str
    operations: tuple[str, ...]              # operation ids in call order
    status: str = "observed"                 # observed in traffic, or declared
    source: str = "har"                      # where the sequence came from
    metadata: dict[str, Any] = field(default_factory=dict)


def collect_flows(
    operations: Sequence[OperationRecord],
    events: Sequence[Any] = (),
    declared_workflows: Sequence[Sequence[str]] = (),
) -> list[OperationFlow]:
    """Collect deduplicated observed HAR flows and declared workflows."""
    raise NotImplementedError("collect_flows is not implemented yet.")


def prefix(
    op: str,
    operations: Sequence[OperationRecord],
    deps: Sequence[DependencyEdge],
    *,
    max_depth: int = 8,
) -> list[str]:
    """Compute the shortest dependency-satisfying chain reaching op (prefers higher-tier edges)."""
    raise NotImplementedError("prefix is not implemented yet.")
