"""S3 allowlist stage: records the allowlist the entry point built for this run.

The entry point builds ``allowlist.generated.json`` from the spec and the
configuration's scope keys before any stage runs and hands it to ``client``;
this stage only checks that it is there and reports its hash, so the hash the
run record holds is the one every request ran under.
"""

from __future__ import annotations

from pathlib import Path

from src.pipeline.context import RunContext, StageResult


def stage_allowlist(ctx: RunContext) -> StageResult:
    """Confirm the run's allowlist exists in the run folder and report its hash and size."""
    if not ctx.allowlist:
        raise ValueError("allowlist stage needs the allowlist built by the entry point")
    path = Path(ctx.run_dir) / "allowlist.generated.json"
    if not path.is_file():
        raise FileNotFoundError(f"allowlist missing from the run folder: {path}")
    return StageResult("allowlist", outputs={"allowlist": str(path)},
                       metrics={"allowlist_hash": ctx.allowlist.get("allowlist_hash"),
                                "entries": len(ctx.allowlist.get("entries") or ()),
                                "excluded_operations": len(ctx.allowlist.get("excluded_operations") or ())})
