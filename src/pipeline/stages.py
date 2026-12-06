"""Stage registry and placeholder stage functions (S1-S10)."""

from __future__ import annotations

from typing import Callable

from src.pipeline.context import RunContext, StageResult

StageFn = Callable[[RunContext], StageResult]

STAGE_ORDER: tuple[str, ...] = (
    "ingest",
    "analyze",
    "allowlist",
    "plant",
    "infer",
    "freeze",
    "calibrate",
    "probe",
    "oracle",
    "report",
)


def stage_ingest(ctx: RunContext) -> StageResult:
    """S1: Ingest HAR/Burp captures and resolve actors via inventory."""
    raise NotImplementedError("stage_ingest is not implemented yet.")


def stage_analyze(ctx: RunContext) -> StageResult:
    """S2: Analyze OpenAPI spec and imported events into operations, fields, deps, flows."""
    raise NotImplementedError("stage_analyze is not implemented yet.")


def stage_allowlist(ctx: RunContext) -> StageResult:
    """S3: Build per-run allowlist.generated.json from spec and config."""
    raise NotImplementedError("stage_allowlist is not implemented yet.")


def stage_plant(ctx: RunContext) -> StageResult:
    """S4: Plant owned objects via analyzer flows and HAR templates."""
    raise NotImplementedError("stage_plant is not implemented yet.")


def stage_infer(ctx: RunContext) -> StageResult:
    """S5: Run GET-first inference, footprints, and destructiveness tagging."""
    raise NotImplementedError("stage_infer is not implemented yet.")


def stage_freeze(ctx: RunContext) -> StageResult:
    """S6: Freeze RSO model_vN immutably."""
    raise NotImplementedError("stage_freeze is not implemented yet.")


def stage_calibrate(ctx: RunContext) -> StageResult:
    """S7: Run calibration probes and record response signatures."""
    raise NotImplementedError("stage_calibrate is not implemented yet.")


def stage_probe(ctx: RunContext) -> StageResult:
    """S8: Execute deterministic F1-F5 template-mutation probes."""
    raise NotImplementedError("stage_probe is not implemented yet.")


def stage_oracle(ctx: RunContext) -> StageResult:
    """S9: Evaluate forwarded probe events against frozen model_vN."""
    raise NotImplementedError("stage_oracle is not implemented yet.")


def stage_report(ctx: RunContext) -> StageResult:
    """S10: Emit review queue, findings summary, and JSONL/HAR exports."""
    raise NotImplementedError("stage_report is not implemented yet.")


STAGE_REGISTRY: dict[str, StageFn] = {
    "ingest": stage_ingest,
    "analyze": stage_analyze,
    "allowlist": stage_allowlist,
    "plant": stage_plant,
    "infer": stage_infer,
    "freeze": stage_freeze,
    "calibrate": stage_calibrate,
    "probe": stage_probe,
    "oracle": stage_oracle,
    "report": stage_report,
}
