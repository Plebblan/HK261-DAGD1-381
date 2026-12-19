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
    """Observed HAR flows: one operation sequence per (actor, session), deduplicated by sequence.

    Only imported events matched to a known operation count. Declared workflows
    are kept as given. Output order and ids are deterministic.
    """
    known = {op.operation_id for op in operations}
    per_session: dict[tuple[str, str], list[tuple[str, int, str]]] = {}
    for index, raw in enumerate(events):
        event = dict(raw) if isinstance(raw, dict) else {}
        if event.get("origin") not in (None, "import"):
            continue
        operation_id = event.get("operation_id")
        if operation_id not in known:
            continue
        key = (str(event.get("actor") or "unknown"), str(event.get("session_id") or ""))
        per_session.setdefault(key, []).append((str(event.get("ts") or ""), index, str(operation_id)))
    sequences: dict[tuple[str, ...], dict[str, Any]] = {}
    for key in sorted(per_session):
        calls = sorted(per_session[key])
        sequence = tuple(operation_id for _, _, operation_id in calls)
        entry = sequences.setdefault(sequence, {"actors": set(), "sessions": 0})
        entry["actors"].add(key[0])
        entry["sessions"] += 1
    flows = [
        OperationFlow(f"flow-{n}", sequence, "observed", "har",
                      {"actors": sorted(info["actors"]), "sessions": info["sessions"]})
        for n, (sequence, info) in enumerate(sorted(sequences.items()), start=1)
    ]
    for n, declared in enumerate(declared_workflows, start=1):
        flows.append(OperationFlow(f"declared-{n}", tuple(declared), "declared", "declared"))
    return flows


def prefix(
    op: str,
    operations: Sequence[OperationRecord],
    deps: Sequence[DependencyEdge],
    *,
    max_depth: int = 8,
) -> list[str]:
    """Shortest chain of producers that satisfies ``op``'s dependencies, producers first, ending with ``op``.

    Breadth-first over non-refuted edges, preferring higher-tier edges and then
    operation id; an operation with no incoming edge needs no prefix.
    """
    rank = {"confirmed": 0, "har": 1, "spec": 2}
    incoming: dict[str, list[DependencyEdge]] = {}
    for edge in deps:
        if edge.tier == "refuted" or edge.producer_op == edge.consumer_op:
            continue
        incoming.setdefault(edge.consumer_op, []).append(edge)
    chain: list[str] = []
    seen = {op}
    frontier = [op]
    for _ in range(max_depth):
        next_frontier = []
        for consumer in frontier:
            edges = sorted(incoming.get(consumer, []), key=lambda e: (rank.get(e.tier, 9), e.producer_op))
            params: dict[str, DependencyEdge] = {}
            for edge in edges:
                params.setdefault(edge.consumer_param, edge)
            for edge in sorted(params.values(), key=lambda e: e.consumer_param):
                if edge.producer_op not in seen:
                    seen.add(edge.producer_op)
                    chain.append(edge.producer_op)
                    next_frontier.append(edge.producer_op)
        if not next_frontier:
            break
        frontier = next_frontier
    return [*reversed(chain), op]
