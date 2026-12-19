"""S1 ingest stage: wires the entry-point inputs to ``ingest_file``.

Reads the inventory, the OpenAPI document and every ``--har`` file named on the
command line; stores each capture's events with ``origin=import`` (verdict
``imported``) and writes ``artifacts/ingest_report.json`` into the run folder.
No HAR is a valid run: the pipeline then works from the spec and inventory alone.
A malformed capture fails the stage (``stop(stage_error)``), as the
adapter fails closed.

Not wired yet: the per-file actor fallback (no CLI syntax for it) and
``crawl_seeds.json`` (only needed once the crawl stage exists).
"""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

from src.ingest.base import ingest_file
from src.inventory.loader import load_inventory
from src.pipeline.context import RunContext, StageResult
from src.spec.loader import load_spec


def stage_ingest(ctx: RunContext) -> StageResult:
    """Import every HAR file of the run and write the ingest report."""
    inputs = ctx.inputs or {}
    inventory_path = inputs.get("inventory")
    openapi_path = inputs.get("openapi")
    if inventory_path is None or openapi_path is None:
        raise ValueError("ingest needs the inventory and OpenAPI paths from the entry point")
    inventory = load_inventory(Path(inventory_path))
    spec = load_spec(openapi_path)

    files = []
    totals = {"total_entries": 0, "imported_count": 0, "rejected_count": 0, "unattributed_count": 0}
    for har in sorted((Path(p) for p in inputs.get("har") or ()), key=str):
        report = ingest_file(har, store=ctx.store, inventory=inventory, spec=spec, run_id=ctx.run_id)
        files.append({"file": str(har), **asdict(report)})
        for key in totals:
            totals[key] += getattr(report, key)

    artifacts = Path(ctx.run_dir) / "artifacts"
    artifacts.mkdir(parents=True, exist_ok=True)
    report_path = artifacts / "ingest_report.json"
    report_path.write_text(json.dumps({"files": files, "totals": totals}, indent=2, default=list), encoding="utf-8")
    return StageResult("ingest", outputs={"ingest_report": str(report_path)},
                       metrics={"har_files": len(files), **totals})
