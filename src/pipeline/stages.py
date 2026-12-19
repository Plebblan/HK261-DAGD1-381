"""Stage registry (in-depth §11, §11.1; DR43).

Every stage has one interface, ``run(ctx) -> StageResult``. A stage that is
not built yet raises ``NotImplementedError`` (its module does not exist yet); the runner turns that
into ``stop(stage_not_implemented)`` and an aborted run with a complete export.
"""

from __future__ import annotations

import importlib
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


def _lazy(name: str, target: str, doc: str) -> StageFn:
    """Stage resolved at call time from ``"package.module:function"``.

    Nothing is imported when the registry is built, so a broken or unbuilt stage
    module cannot stop the entry point from starting (in-depth §11.3). A module
    or function that does not exist yet counts as unbuilt
    (``NotImplementedError`` → ``stop(stage_not_implemented)``); any other import
    failure propagates and becomes ``stop(stage_error)``.
    """
    module_name, _, attr = target.partition(":")

    def stage(ctx: RunContext) -> StageResult:
        try:
            module = importlib.import_module(module_name)
        except ModuleNotFoundError as exc:
            if exc.name and (module_name == exc.name or module_name.startswith(exc.name + ".")):
                raise NotImplementedError(f"stage {name} is not implemented yet ({target})") from exc
            raise
        func = getattr(module, attr, None)
        if func is None:
            raise NotImplementedError(f"stage {name} is not implemented yet ({target})")
        return func(ctx)

    stage.__name__ = f"stage_{name}"
    stage.__doc__ = doc
    stage.target = target  # type: ignore[attr-defined]
    return stage


def stage_crawl(ctx: RunContext) -> StageResult:
    """S1b: optional crawl; skipped unless ``crawler.enabled`` (Q-28)."""
    crawler = ctx.config.get("crawler") or {}
    if not crawler.get("enabled", False):
        return StageResult("crawl", status="skipped", metrics={"reason": "crawler_disabled"})
    raise NotImplementedError("stage crawl is not implemented yet")


STAGE_REGISTRY: dict[str, StageFn] = {
    # Each stage lives in the module named here; until that module exists the
    # stage counts as unbuilt (in-depth §10, §11.1, §11.3).
    "ingest": _lazy("ingest", "src.ingest.stage:stage_ingest", "S1: ingest HAR captures and resolve actors via inventory."),
    "crawl": stage_crawl,
    "analyze": _lazy("analyze", "src.spec.analyzer.stage:stage_analyze", "S2: operations, fields, dependencies, flows."),
    "allowlist": _lazy("allowlist", "src.allowlist.stage:stage_allowlist", "S3: build allowlist.generated.json from spec and config."),
    "plant": _lazy("plant", "src.planting.stage:stage_plant", "S4: plant owned objects (in-depth §10.1)."),
    "infer": _lazy("infer", "src.inference.stage:stage_infer", "S5: classify operations on sacrificial objects, tags.json (in-depth §10.2)."),
    "assemble_freeze": _lazy("assemble_freeze", "src.model.stage:stage_assemble_freeze", "S6: assemble oracle inputs and freeze model_vN."),
    "probe": _lazy("probe", "src.probes.stage:stage_probe", "S7: template-mutation probes F1-F5 (in-depth §10.3)."),
    "oracle": _lazy("oracle", "src.oracle.stage:stage_oracle", "S8: judge attack steps against model_vN (in-depth §10.4)."),
    "report": _lazy("report", "src.control.report:stage_report", "S9: review queue and summary."),
}
