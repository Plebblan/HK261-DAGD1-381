"""Pipeline orchestration: stage registry, run context, run control and runner."""

from __future__ import annotations

from src.pipeline.context import RunContext, StageResult
from src.pipeline.run_control import RunControl, RunControlConfig
from src.pipeline.runner import PipelineError, PipelineRunner, RunOutcome
from src.pipeline.stages import STAGE_ORDER, STAGE_REGISTRY, TRAFFIC_STAGES

__all__ = [
    "PipelineError",
    "PipelineRunner",
    "RunContext",
    "RunControl",
    "RunControlConfig",
    "RunOutcome",
    "STAGE_ORDER",
    "STAGE_REGISTRY",
    "StageResult",
    "TRAFFIC_STAGES",
]
