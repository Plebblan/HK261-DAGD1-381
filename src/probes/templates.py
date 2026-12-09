"""Deterministic template-mutation probe generation for F1-F5."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class ProbeCase:
    """Single authorization or business-logic probe generated from the frozen model."""

    probe_id: str
    family: str
    operation_id: str
    actor: str
    method: str
    path: str
    headers: dict[str, str] = field(default_factory=dict)
    body: Any = None
    target_object_id: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


def generate_probes(
    *,
    model: Any,
    families: tuple[str, ...] = ("F1", "F2", "F3", "F4", "F5"),
) -> list[ProbeCase]:
    """Generate deterministic F1-F5 probes from the frozen model.

    Every probe sequence starts with the owner's own request, which is the
    allow baseline.
    """
    raise NotImplementedError("generate_probes is not implemented yet.")
