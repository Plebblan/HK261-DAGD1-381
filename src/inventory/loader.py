"""Inventory loader for hosts, actors, credential sources, and token-to-actor resolution."""

from __future__ import annotations

import base64
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

import yaml


class InventoryLoadError(ValueError):
    """Raised when an inventory configuration is invalid or contains inline secrets."""


@dataclass(frozen=True)
class ActorConfig:
    """Configured actor definition without persisted secret values."""

    label: str
    role: str | None = None
    tenant: str | None = None
    credential_source: str | None = None
    identifiers: tuple[str, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class Inventory:
    """In-memory target inventory used by ingest, client, and planting."""

    target_id: str
    hosts: tuple[str, ...] = ()
    actors: dict[str, ActorConfig] = field(default_factory=dict)
    seed_objects: tuple[dict[str, Any], ...] = ()

    def resolve_actor(
        self,
        headers: Mapping[str, str] | None = None,
        token: str | None = None,
    ) -> str:
        """Resolve an actor label from request headers or bearer token, else 'unknown'."""
        raise NotImplementedError("Inventory.resolve_actor is not implemented yet.")

    def get_credentials(self, actor_label: str) -> dict[str, str]:
        """Resolve runtime credentials for an actor from environment variables."""
        raise NotImplementedError("Inventory.get_credentials is not implemented yet.")


def load_inventory(
    path: Path,
    *,
    env: Mapping[str, str] | None = None,
) -> Inventory:
    """Load and validate config/<target>/inventory.yaml, ensuring anonymous actor exists."""
    raise NotImplementedError("load_inventory is not implemented yet.")
