"""Resource-State-Ownership (RSO) model types, evidence tiers, and lifecycle status."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class EvidenceTier(str, Enum):
    """Ownership evidence strength tier."""

    STRONG = "strong"
    MEDIUM = "medium"
    WEAK = "weak"


class LifecycleStatus(str, Enum):
    """Model element promotion lifecycle."""

    INFERRED = "inferred"
    PROBED = "probed"
    HUMAN_CONFIRMED = "human_confirmed"
    REJECTED = "rejected"


@dataclass(frozen=True)
class TrackedObject:
    """Tracked resource instance with ownership/visibility provenance."""

    object_id: str
    resource_type: str
    owner: str | None = None
    tenant: str | None = None
    relation: str = "visible_to"
    tier: EvidenceTier = EvidenceTier.WEAK
    status: LifecycleStatus = LifecycleStatus.INFERRED
    source_event_id: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class RSOModel:
    """Versioned system model consumed by probes and the oracle."""

    version: str
    actors: dict[str, dict[str, Any]] = field(default_factory=dict)
    objects: dict[str, TrackedObject] = field(default_factory=dict)
    operations: dict[str, dict[str, Any]] = field(default_factory=dict)
    field_policies: dict[str, dict[str, Any]] = field(default_factory=dict)
    normalization_version: str = "v1"
    frozen: bool = False
