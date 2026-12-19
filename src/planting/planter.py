"""Per-actor object planting via analyzer flows and HAR templates."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Sequence


@dataclass(frozen=True)
class PlantedObject:
    """Object created during planting with known owner provenance."""

    object_id: str
    resource_type: str
    owner: str                               # actor that created the object
    operation_id: str                        # producer operation that created it
    evidence_event_id: str                   # event of the creating request
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class PlantingResult:
    """Outcome of a planting stage run."""

    planted: tuple[PlantedObject, ...] = ()
    unplanted_operations: tuple[str, ...] = ()   # producer operations that planted nothing
    errors: tuple[str, ...] = ()


class SeedPlanter:
    """Executes producer-consumer flows through GatewayClient to plant owned objects."""

    def __init__(self, *, client: Any, inventory: Any) -> None:
        self.client = client
        self.inventory = inventory

    def plant_from_flows(
        self,
        flows: Sequence[Any],
        *,
        run_id: str,
    ) -> PlantingResult:
        """Replay planting flows per actor and report unplanted operations."""
        raise NotImplementedError("SeedPlanter.plant_from_flows is not implemented yet.")
