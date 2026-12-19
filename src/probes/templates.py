"""Deterministic template-mutation probe generation for F1-F5."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class ProbeCase:
    """Single authorization or business-logic probe generated from the frozen model."""

    probe_id: str
    family: str                                      # F1-F5
    operation_id: str
    actor: str                                       # inventory actor that sends the probe
    method: str
    path: str
    headers: dict[str, str] = field(default_factory=dict)
    body: Any = None
    target_object_id: str | None = None              # object the probe tries to reach
    metadata: dict[str, Any] = field(default_factory=dict)


def generate_probes(
    *,
    model: Any,
    families: tuple[str, ...] = ("F1", "F2", "F3", "F4", "F5"),
) -> list[ProbeCase]:
    """Generate deterministic F1-F5 probes from the frozen model.

    Baselines: F2 is preceded by a permitted actor's request (a cell
    ``allow``); with no permitted actor the attack is still sent and the
    verdict is fixed to ``needs_review`` / ``no_observable``. F3-R and F5 have
    no baseline: ``valid_request`` (c) means the sequence prefix succeeded.
    """
    raise NotImplementedError("generate_probes is not implemented yet.")
