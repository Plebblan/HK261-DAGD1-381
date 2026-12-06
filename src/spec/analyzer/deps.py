"""Stage c: Producer-consumer dependency graph construction."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Sequence

from src.spec.loader import NormalizedSpec


@dataclass(frozen=True)
class DependencyEdge:
    """Directed producer.op.field -> consumer.op.param dependency edge."""

    producer_op: str
    producer_field: str
    consumer_op: str
    consumer_param: str
    source: str
    confidence: float = 0.0
    status: str = "inferred"
    metadata: dict[str, Any] = field(default_factory=dict)


def build_dependency_graph(
    spec: NormalizedSpec,
    events: Sequence[Any] = (),
) -> list[DependencyEdge]:
    """Build deterministic dependency graph from OpenAPI links, name/type matches, and HAR."""
    raise NotImplementedError("build_dependency_graph is not implemented yet.")
