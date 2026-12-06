"""Per-operation calibration probes (owner, anonymous, nonexistent, malformed)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class CalibrationSignature:
    """Response signature profile for an operation under calibration cases."""

    operation_id: str
    distinguishable: bool = False
    status_unreliable: bool = False
    owner_sig: dict[str, Any] = field(default_factory=dict)
    anon_sig: dict[str, Any] = field(default_factory=dict)
    nonexistent_sig: dict[str, Any] = field(default_factory=dict)
    malformed_sig: dict[str, Any] = field(default_factory=dict)


def run_calibration(
    *,
    model: Any,
    client: Any,
    run_id: str,
) -> dict[str, CalibrationSignature]:
    """Execute calibration probes per operation and compute response signatures."""
    raise NotImplementedError("run_calibration is not implemented yet.")
