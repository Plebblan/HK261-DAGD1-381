"""Oracle verdict logic using the frozen model and forwarded events."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal, Sequence


@dataclass(frozen=True)
class OracleVerdict:
    """Judgement produced by the oracle: violation | safe | needs_review."""

    finding_id: str                                                  # deterministic id of the finding it produces
    family: str                                                      # F1-F5
    verdict: str                                                     # violation | safe | needs_review
    reason_code: str                                                 # machine-readable cause of the verdict
    event_ids: tuple[str, ...] = ()                                  # events the verdict rests on
    summary: str = ""                                                # one-line explanation for the report
    evidence_level: Literal["E0", "E1", "E2", "E3"] = "E0"           # strength of the evidence, E0 weakest
    finding_class: Literal["primary", "secondary"] = "primary"       # secondary findings attach to a primary one
    metadata: dict[str, Any] = field(default_factory=dict)


def evaluate_probes(
    *,
    model: Any,
    events: Sequence[Any],
) -> list[OracleVerdict]:
    """Evaluate forwarded probe events against frozen model; ignores non-forwarded and imported events."""
    raise NotImplementedError("evaluate_probes is not implemented yet.")
