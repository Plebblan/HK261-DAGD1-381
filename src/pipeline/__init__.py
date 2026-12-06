"""Pipeline orchestration: stage registry, run context, and runner."""

from __future__ import annotations

from src.pipeline.context import RunContext, StageResult
from src.pipeline.runner import PipelineError, PipelineRunner
from src.pipeline.stages import STAGE_ORDER, STAGE_REGISTRY

__all__ = [
    "PipelineError",
    "PipelineRunner",
    "RunContext",
    "STAGE_ORDER",
    "STAGE_REGISTRY",
    "StageResult",
]
