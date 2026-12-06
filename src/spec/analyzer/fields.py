"""Stage b: Resource field classification and mass-assignment candidate discovery."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Sequence

from src.spec.loader import NormalizedSpec


@dataclass(frozen=True)
class FieldClassification:
    """Classification of a single resource field with supporting signals."""

    resource: str
    field_name: str
    classification: str
    signals: tuple[str, ...] = ()
    confidence: float = 0.0
    metadata: dict[str, Any] = field(default_factory=dict)


def classify_fields(
    spec: NormalizedSpec,
    events: Sequence[Any] = (),
) -> dict[str, Any]:
    """Classify resource fields (user_writable, server_controlled, ownership_bearing, sensitive_candidate)."""
    raise NotImplementedError("classify_fields is not implemented yet.")
