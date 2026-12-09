"""Immutable model freeze and versioned persistence helpers."""

from __future__ import annotations

import json
from typing import Any

from src.model.rso import RSOModel


class ModelFreezeError(RuntimeError):
    """Raised on duplicate model version or mutation attempt on a frozen model."""


def freeze_model(
    model: RSOModel,
    *,
    store: Any,
    reason: str = "initial_freeze",
) -> RSOModel:
    """Persist model_vN immutably to the store and mark it frozen."""
    raise NotImplementedError("freeze_model is not implemented yet.")


def load_frozen_model(store: Any, version: str) -> RSOModel:
    """Load an immutable model_vN snapshot from the store."""
    raise NotImplementedError("load_frozen_model is not implemented yet.")
