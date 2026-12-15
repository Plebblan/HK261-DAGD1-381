"""Stage registry (in-depth §11, §11.1; DR43).

Every stage has one interface, ``run(ctx) -> StageResult``. A stage that is
not built yet is a stub raising ``NotImplementedError``; the runner turns that
into ``stop(stage_not_implemented)`` and an aborted run with a complete export.
"""

from __future__ import annotations

from typing import Callable

from src.pipeline.context import RunContext, StageResult

StageFn = Callable[[RunContext], StageResult]

STAGE_ORDER: tuple[str, ...] = (
    "ingest",            # S1
    "crawl",             # S1b, optional (DR23, Q-28)
    "analyze",           # S2
    "allowlist",         # S3
    "plant",             # S4
    "infer",             # S5
    "assemble_freeze",   # S6 (DR33)
    "probe",             # S7
    "oracle",            # S8
    "report",            # S9
)

# Stages that send traffic: they refuse to start without an active egress guard (DR18).
TRAFFIC_STAGES = frozenset({"crawl", "plant", "infer", "probe"})


def _stub(name: str, doc: str) -> StageFn:
    def stage(ctx: RunContext) -> StageResult:
        raise NotImplementedError(f"stage {name} is not implemented yet")
    stage.__name__ = f"stage_{name}"
    stage.__doc__ = doc
    return stage


def stage_crawl(ctx: RunContext) -> StageResult:
    """S1b: optional crawl; skipped unless ``crawler.enabled`` (Q-28)."""
    crawler = ctx.config.get("crawler") or {}
    if not crawler.get("enabled", False):
        return StageResult("crawl", status="skipped", metrics={"reason": "crawler_disabled"})
    raise NotImplementedError("stage crawl is not implemented yet")


STAGE_REGISTRY: dict[str, StageFn] = {
    "ingest": _stub("ingest", "S1: ingest HAR captures and resolve actors via inventory."),
    "crawl": stage_crawl,
    "analyze": _stub("analyze", "S2: operations, fields, dependencies, flows."),
    "allowlist": _stub("allowlist", "S3: build allowlist.generated.json from spec and config."),
    "plant": _stub("plant", "S4: plant owned objects."),
    "infer": _stub("infer", "S5: classify unknown operations, footprints, tags.json."),
    "assemble_freeze": _stub("assemble_freeze", "S6: assemble oracle inputs and freeze model_vN."),
    "probe": _stub("probe", "S7: template-mutation probes F1-F5."),
    "oracle": _stub("oracle", "S8: judge attack steps against model_vN."),
    "report": _stub("report", "S9: review queue and summary."),
}
