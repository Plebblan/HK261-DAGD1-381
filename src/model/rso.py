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

    INFERRED = "inferred"                    # derived from the spec or traffic, not tested
    PROBED = "probed"                        # confirmed by a probe
    HUMAN_CONFIRMED = "human_confirmed"      # stated by the operator, e.g. in the inventory
    REJECTED = "rejected"                    # disproved; not used


@dataclass(frozen=True)
class TrackedObject:
    """Tracked resource instance with ownership/visibility provenance."""

    object_id: str
    resource_type: str
    owner: str | None = None                 # owning actor, when known
    tenant: str | None = None                # owning tenant, when known
    relation: str = "visible_to"             # how ``owner`` relates to the object
    tier: EvidenceTier = EvidenceTier.WEAK   # strength of the ownership evidence
    status: LifecycleStatus = LifecycleStatus.INFERRED
    source_event_id: str | None = None       # event the object was first seen in
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class RSOModel:
    """Versioned system model consumed by probes and the oracle."""

    version: str                                                        # model_vN
    actors: dict[str, dict[str, Any]] = field(default_factory=dict)     # actor id -> role, tenant, sessions
    objects: dict[str, TrackedObject] = field(default_factory=dict)     # object id -> tracked object
    operations: dict[str, dict[str, Any]] = field(default_factory=dict) # operation id -> classification and tags
    field_policies: dict[str, dict[str, Any]] = field(default_factory=dict)   # field -> who may read or write it
    normalization_version: str = "v1"                                   # version of the response normalization used for hashes
    frozen: bool = False                                                # true once persisted; no further changes
