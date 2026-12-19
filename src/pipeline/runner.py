"""Run lifecycle: stage sequencing under one run-control state.

The runner owns ``RunControl``. A stage stub (``NotImplementedError``) or a
failing stage pushes a stop; the lifecycle still completes: drain the writer,
finish the run with ``abort`` and ``control_summary`` (run 1.1.0), export.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Mapping, Sequence

from src.client import egress_guard
from src.client.egress_guard import EgressViolation
from src.common.control import Signal
from src.control.kill_file import KillFileWatcher
from src.pipeline.context import RunContext, StageResult
from src.pipeline.run_control import RunControl, RunControlConfig
from src.pipeline.stages import STAGE_ORDER, STAGE_REGISTRY, TRAFFIC_STAGES, StageFn
from src.store.export import export_run

logger = logging.getLogger(__name__)


class PipelineError(RuntimeError):
    """Raised on invalid stage selection or a run that cannot be started."""


@dataclass
class RunOutcome:
    """What a run ended with: its status, the stage results and where the exports are."""

    status: str                                   # ok | degraded | aborted
    results: list[StageResult] = field(default_factory=list)   # results of the stages that finished
    abort: dict | None = None                     # run.json ``abort`` when the run was stopped
    exports: Path | None = None                   # exports folder
    export_error: str | None = None               # why the export failed, if it did


class PipelineRunner:
    """Orchestrates stage execution across a run's lifecycle."""

    def __init__(self, ctx: RunContext, *, registry: Mapping[str, StageFn] | None = None) -> None:
        self.ctx = ctx
        self.registry = dict(registry or STAGE_REGISTRY)

    def select(self, from_stage: str | None, to_stage: str | None) -> list[str]:
        """Stage names from ``from_stage`` to ``to_stage`` inclusive, in run order."""
        for name in (from_stage, to_stage):
            if name is not None and name not in STAGE_ORDER:
                raise PipelineError(f"unknown stage: {name}")
        start = STAGE_ORDER.index(from_stage) if from_stage else 0
        end = STAGE_ORDER.index(to_stage) if to_stage else len(STAGE_ORDER) - 1
        if start > end:
            raise PipelineError(f"--from {from_stage} comes after --to {to_stage}")
        return list(STAGE_ORDER[start:end + 1])

    def run(self, *, from_stage: str | None = None, to_stage: str | None = None,
            stages: Sequence[str] | None = None) -> RunOutcome:
        """Run the selected stages until done or stopped, then finish and export the run."""
        ctx = self.ctx
        selection = list(stages) if stages is not None else self.select(from_stage, to_stage)
        unknown = [name for name in selection if name not in self.registry]
        if unknown:
            raise PipelineError(f"unknown stage: {', '.join(unknown)}")
        if ctx.store is None:
            raise PipelineError("a run needs a store")
        self._open_run()
        control = ctx.control
        if control is None:
            control = RunControl(RunControlConfig.from_config(ctx.config),
                                 sink=lambda record: ctx.store.append_control_event(run_id=ctx.run_id, record=record))
            ctx.control = control

        isolation = ctx.config.get("isolation") or {}
        crawler_on = "crawl" in selection and bool((ctx.config.get("crawler") or {}).get("enabled"))
        # Executables are allowed only when the crawl stage will run.
        egress_guard.activate(
            allowed_executables=isolation.get("allowed_executables") or () if crawler_on else (),
            on_violation=lambda reason: control.push(Signal("egress_guard", "stop", "egress_violation", stage=ctx.stage)),
        )
        kill_file = (ctx.config.get("run_control") or {}).get("kill_file")
        watcher = KillFileWatcher(kill_file, control).start() if kill_file else None

        outcome = RunOutcome(status="ok")
        progress = ctx.progress
        progress.run_start(run_id=ctx.run_id, target=ctx.target_id, dry_run=ctx.dry_run)
        try:
            for name in selection:
                if control.snapshot().stopped:
                    break
                ctx.stage = name
                progress.stage_start(name)
                if name in TRAFFIC_STAGES and not egress_guard.is_active():
                    control.push(Signal("runner", "stop", "stage_error", stage=name))
                    progress.stage_failed(status="error", reason="egress guard not active")
                    break
                try:
                    result = self.registry[name](ctx)
                    outcome.results.append(result)
                    progress.stage_end(result)
                except NotImplementedError:
                    control.push(Signal("runner", "stop", "stage_not_implemented", stage=name))
                    progress.stage_failed(status="stopped", reason="stage_not_implemented")
                except EgressViolation:
                    control.push(Signal("egress_guard", "stop", "egress_violation", stage=name))
                    progress.stage_failed(status="stopped", reason="egress_violation")
                except Exception as exc:
                    logger.exception("stage %s failed", name)
                    control.push(Signal("runner", "stop", "stage_error", stage=name))
                    progress.stage_failed(status="error", reason=type(exc).__name__)
                if control.snapshot().stopped:
                    progress.stage_failed(status="stopped", reason=str((control.abort or {}).get("reason") or "stopped"))
        finally:
            if watcher is not None:
                watcher.stop()
            egress_guard.deactivate()
        self._finish(control, outcome)
        progress.run_end(status=outcome.status, stop_reason=(outcome.abort or {}).get("reason"))
        return outcome

    # ------------------------------------------------------------------ lifecycle
    def _open_run(self) -> None:
        """Create the run record unless it already exists."""
        ctx = self.ctx
        if ctx.store.get_run(run_id=ctx.run_id) is not None:
            return
        crawler = ctx.config.get("crawler") or {}
        ctx.store.create_run(
            run_id=ctx.run_id, target=ctx.target_id, seed_id=ctx.seed_id,
            isolation_mode=ctx.isolation_mode, hashes=dict(ctx.hashes),
            crawler={"enabled": bool(crawler.get("enabled", False)),
                     "api_permission_discovery": bool(crawler.get("api_permission_discovery", False))},
        )

    def _finish(self, control: RunControl, outcome: RunOutcome) -> None:
        """Drain the writer, close the run record with its abort and control summary, export."""
        ctx = self.ctx
        stats: dict = {"egress_violations": egress_guard.violations()}
        if ctx.writer is not None:
            try:
                ctx.writer.close()
                stats.update(ctx.writer.stats())
            except Exception as exc:  # an unhealthy writer marks the run degraded (it already pushed its stop)
                logger.error("writer did not drain cleanly: %s", exc)
                stats["writer_error"] = type(exc).__name__
        abort = control.abort if control.snapshot().stopped else None
        outcome.abort = abort
        status = "aborted" if abort else "ok"
        ctx.store.finish_run(run_id=ctx.run_id, status=status, stats=stats, abort=abort,
                             control_summary=control.summary())
        outcome.status = ctx.store.get_run(run_id=ctx.run_id)["status"]
        try:
            outcome.exports = export_run(ctx.store, run_id=ctx.run_id, runs_root=ctx.runs_root)
        except Exception as exc:  # reported, not raised: the run record is already final
            logger.error("export failed: %s", exc)
            outcome.export_error = str(exc)
