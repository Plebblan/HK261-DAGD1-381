"""S2 analyze stage: wires the spec and the imported events to the analyzer.

Runs the analyzer steps and writes each artifact into
``<run>/artifacts/`` as soon as it exists: a. ``operations.json``,
b. ``fields.json``, c. ``deps.json``, d. ``flows.json``, e. ``resources.json``.
Step b runs last, because it needs the resource types from e.
Object traces (f) and F3 candidates are not built yet.

Reads the ``NormalizedSpec`` and the run's imported events only; no policy or
ground truth.
"""

from __future__ import annotations

from pathlib import Path

from src.pipeline.context import RunContext, StageResult
from src.spec.analyzer.artifacts import write_artifact
from src.spec.analyzer.classify import classify_operations, to_artifact as operations_artifact
from src.spec.analyzer.deps import build_dependency_graph, to_artifact as deps_artifact
from src.spec.analyzer.fields import classify_fields, to_artifact as fields_artifact
from src.spec.analyzer.flows import collect_flows
from src.spec.analyzer.resources import build_resources
from src.inventory.loader import load_inventory
from src.spec.loader import load_spec


def stage_analyze(ctx: RunContext) -> StageResult:
    """Classify operations and fields, build the dependency graph and collect flows, writing each artifact."""
    openapi_path = (ctx.inputs or {}).get("openapi")
    if openapi_path is None:
        raise ValueError("analyze needs the OpenAPI path from the entry point")
    spec = load_spec(openapi_path)
    events = [dict(row) for row in ctx.store.get_events(run_id=ctx.run_id) if row.get("origin") == "import"]

    artifacts = Path(ctx.run_dir) / "artifacts"
    artifacts.mkdir(parents=True, exist_ok=True)
    outputs: dict[str, str] = {}

    operations = classify_operations(spec, events)
    write_artifact(operations_artifact(operations, spec=spec, events=events), artifacts / "operations.json")
    outputs["operations"] = str(artifacts / "operations.json")

    edges = build_dependency_graph(spec, events)
    write_artifact(deps_artifact(edges), artifacts / "deps.json")
    outputs["deps"] = str(artifacts / "deps.json")

    flows = collect_flows(operations, events)
    write_artifact({"flows": [flow.__dict__ for flow in flows]}, artifacts / "flows.json")
    outputs["flows"] = str(artifacts / "flows.json")

    inventory_path = (ctx.inputs or {}).get("inventory")
    inventory = load_inventory(Path(inventory_path)) if inventory_path else None
    resources = build_resources(spec, events, inventory, edges)
    write_artifact(resources, artifacts / "resources.json")
    outputs["resources"] = str(artifacts / "resources.json")
    types = {operation_id: row["type"] for operation_id, row in resources["operations"].items()}
    write_artifact(fields_artifact(classify_fields(spec, events, types)), artifacts / "fields.json")
    outputs["fields"] = str(artifacts / "fields.json")
    return StageResult("analyze", outputs=outputs,
                       metrics={"operations": len(operations), "edges": len(edges), "flows": len(flows),
                                "resource_types": len(resources["types"]), "unmapped": len(resources["unmapped"]),
                                "imported_events": len(events)})
