"""Oracle verdict logic using the frozen model and forwarded events."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal, Sequence


@dataclass(frozen=True)
class OracleVerdict:
    """Judgement produced by the oracle: violation | safe | needs_review."""

    finding_id: str
    family: str
    verdict: str
    reason_code: str
    event_ids: tuple[str, ...] = ()
    summary: str = ""
    evidence_level: Literal["E0", "E1", "E2", "E3"] = "E0"
    finding_class: Literal["primary", "secondary"] = "primary"
    metadata: dict[str, Any] = field(default_factory=dict)


def evaluate_probes(
    *,
    model: Any,
    events: Sequence[Any],
) -> list[OracleVerdict]:
    """Evaluate forwarded probe events against frozen model; ignores non-forwarded and imported events."""
    raise NotImplementedError("evaluate_probes is not implemented yet.")
