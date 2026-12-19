"""Observed state graph representation for status-like resource fields."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from src.model.rso import LifecycleStatus


@dataclass(frozen=True)
class StateNode:
    """Observed value of a status-like field on a resource type."""

    resource_type: str
    state_value: str
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class StateEdge:
    """Observed or hypothesized transition between resource states."""

    resource_type: str
    from_state: str
    to_state: str
    operation_id: str
    actor: str | None = None                 # actor that made the transition, if observed
    preconditions: tuple[str, ...] = ()      # conditions that must hold before the operation
    is_negative: bool = False                # hypothesized transition the target should refuse
    status: LifecycleStatus = LifecycleStatus.INFERRED
    metadata: dict[str, Any] = field(default_factory=dict)


class ObservedStateGraph:
    """Mutable builder for observed state transitions prior to model freeze."""

    def __init__(self) -> None:
        self.nodes: dict[tuple[str, str], StateNode] = {}   # (resource_type, state_value) -> node
        self.edges: list[StateEdge] = []

    def add_node(self, node: StateNode) -> None:
        """Register an observed state node."""
        raise NotImplementedError("ObservedStateGraph.add_node is not implemented yet.")

    def add_edge(self, edge: StateEdge) -> None:
        """Register an observed or negative-hypothesis state edge."""
        raise NotImplementedError("ObservedStateGraph.add_edge is not implemented yet.")

    def to_dict(self) -> dict[str, Any]:
        """Serialize graph deterministically for model_vN persistence."""
        raise NotImplementedError("ObservedStateGraph.to_dict is not implemented yet.")
