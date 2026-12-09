"""Inference package for GET-first classification, footprints, and destructiveness tags."""

from __future__ import annotations

from src.inference.footprints import EffectFootprint, compute_footprint, normalized_hash
from src.inference.tagging import DestructivenessTag, infer_destructiveness_tags

__all__ = [
    "DestructivenessTag",
    "EffectFootprint",
    "compute_footprint",
    "infer_destructiveness_tags",
    "normalized_hash",
]
