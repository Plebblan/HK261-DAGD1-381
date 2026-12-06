"""Pipeline runner managing run lifecycle, stage sequencing, and store drain."""

from __future__ import annotations

from typing import Sequence

from src.pipeline.context import RunContext, StageResult
from src.pipeline.stages import STAGE_ORDER, STAGE_REGISTRY


class PipelineError(RuntimeError):
    """Raised on invalid stage selection, failed preflight gate, or stage failure."""


class PipelineRunner:
    """Orchestrates stage execution across a run's lifecycle."""

    def __init__(self, ctx: RunContext) -> None:
        self.ctx = ctx

    def run(
        self,
        *,
        from_stage: str | None = None,
        to_stage: str | None = None,
        stages: Sequence[str] | None = None,
    ) -> list[StageResult]:
        """Execute selected pipeline stages in order with lifecycle setup and teardown."""
        raise NotImplementedError("PipelineRunner.run is not implemented yet.")
