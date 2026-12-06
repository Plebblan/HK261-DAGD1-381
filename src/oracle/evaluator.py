"""Oracle verdict logic using frozen model, calibration signatures, and forwarded events."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Sequence


@dataclass(frozen=True)
class OracleVerdict:
    """Judgement produced by the oracle: violation | safe | needs_review."""

    finding_id: str
    family: str
    verdict: str
    reason_code: str
    event_ids: tuple[str, ...] = ()
    summary: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)


def evaluate_probes(
    *,
    model: Any,
    signatures: dict[str, Any],
    events: Sequence[Any],
) -> list[OracleVerdict]:
    """Evaluate forwarded probe events against frozen model; ignores non-forwarded and imported events."""
    raise NotImplementedError("evaluate_probes is not implemented yet.")
