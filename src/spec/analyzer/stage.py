"""S2 analyze stage (in-depth §8, §11.1): wires the spec and the imported events to the analyzer.

Runs the built analyzer steps in the documented order and writes each artifact
into ``<run>/artifacts/`` as soon as it exists: a. ``operations.json``,
b. ``fields.json``, c. ``deps.json``. Step d (``collect_flows``, ``flows.json``)
is still a stub: it raises ``NotImplementedError`` after a–c are written, so the
run stops here with ``stage_not_implemented`` and a–c stay in the run folder
(DR43; owner ruling: raise not implemented and exit).

Reads the ``NormalizedSpec`` and the run's imported events only; no policy or
ground truth (§8).
"""

from __future__ import annotations

from pathlib import Path

from src.pipeline.context import RunContext, StageResult
from src.spec.analyzer.artifacts import write_artifact
from src.spec.analyzer.classify import classify_operations, to_artifact as operations_artifact
from src.spec.analyzer.deps import build_dependency_graph, to_artifact as deps_artifact
from src.spec.analyzer.fields import classify_fields, to_artifact as fields_artifact
from src.spec.analyzer.flows import collect_flows
from src.spec.loader import load_spec


def stage_analyze(ctx: RunContext) -> StageResult:
    openapi_path = (ctx.inputs or {}).get("openapi")
    if openapi_path is None:
        raise ValueError("analyze needs the OpenAPI path from the entry point")
    spec = load_spec(openapi_path)
    events = [dict(row) for row in ctx.store.get_events(run_id=ctx.run_id) if row.get("origin") == "import"]

    artifacts = Path(ctx.run_dir) / "artifacts"
    artifacts.mkdir(parents=True, exist_ok=True)
    outputs: dict[str, str] = {}

    operations = classify_operations(spec, events)                                   # a
    write_artifact(operations_artifact(operations, spec=spec, events=events), artifacts / "operations.json")
    outputs["operations"] = str(artifacts / "operations.json")

    write_artifact(fields_artifact(classify_fields(spec, events)), artifacts / "fields.json")   # b
    outputs["fields"] = str(artifacts / "fields.json")

    edges = build_dependency_graph(spec, events)                                     # c
    write_artifact(deps_artifact(edges), artifacts / "deps.json")
    outputs["deps"] = str(artifacts / "deps.json")

    flows = collect_flows(operations, events)                                        # d: raises until built
    write_artifact({"flows": [flow.__dict__ for flow in flows]}, artifacts / "flows.json")
    outputs["flows"] = str(artifacts / "flows.json")
    return StageResult("analyze", outputs=outputs,
                       metrics={"operations": len(operations), "edges": len(edges), "flows": len(flows),
                                "imported_events": len(events)})
