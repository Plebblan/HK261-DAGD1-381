# 11. `pipeline` (L7) [CORE, thin first]

[Architecture index](../../architecture_indepth.md) · Also here: [run control (§11.2)](run-control.md), [entry point (§11.3)](entry-point.md)

**Stage contract:** `def stage(ctx: RunContext) -> StageResult`. A stage reads inputs from the store or run folder and writes outputs there. Stages never call each other, so each is runnable and testable alone, and checkpoint/resume becomes possible later.

**Stage registry (reads → writes; traffic?)**

| Stage | Reads | Writes | Traffic |
|---|---|---|---|
| ingest | HAR, inventory | events (import), actor map, `crawl_seeds.json` | no |
| crawl (optional, S1b) | config, inventory, `crawl_seeds.json` | events (`origin=crawler`), `field_access.json`, HAR export | yes |
| analyze | spec, events | operations, fields, deps, flows | no |
| allowlist | spec, config | allowlist | no |
| plant ([§10.1](../planting/README.md)) | analyzer artifacts, imported events, allowlist, inventory | `created.jsonl`, `recipes.json`, tenant checks, `unplanted.json`, `dep_feedback.jsonl` | yes |
| infer ([§10.2](../inference/README.md)) | recipes, created objects, analyzer artifacts, config | `planted.jsonl` (binding observations), volatile masks, footprints, `tags.json`, state observations, list projections, `dep_feedback.jsonl` | yes |
| assemble + freeze (S6) | analyzer, plant and infer outputs, crawler trace, inventory | `model_vN` (oracle inputs), review queue entries | no |
| probe ([§10.3](../probes/README.md)) | `model_vN`, recipes, `f3_candidates.json`, tags, volatile masks, inventory | evidence events with `step_role`, object registry, `sequences.jsonl` | yes |
| oracle ([§10.4](../oracle/README.md)) | `model_vN`, evidence, object registry, sequences | findings, review queue entries | no |
| report | findings, `sequences.jsonl`, recipes | review queue, exports, replay files `exports/replay/<finding_id>.http` (Q-94) | no |

**Run lifecycle (owned by `runner.py`):** make `run_id` → reset the target's log directory → configure component loggers → copy config snapshot and generated allowlist into the run folder → write the run record (including `isolation_mode`, hashes) → run the stages → drain the writer, record `queue_stats`, close the store. Traffic stages refuse to start without an allowlist, a configured isolation mode and a passing ready check ([§5.5](../session/README.md): egress guard active, allowlist present, liveness per actor). The run record stores `seed_id` from the configuration (Q-82).

**CLI:** thin: `run --config FILE --openapi FILE --har FILE… --inventory FILE [--dry-run]` runs every stage from the start and exits at the first unbuilt one ([§11.3](entry-point.md)).

**Run folder:** `runs/<target>/<run_id>/` holds `run.json`, `config.snapshot.yaml`, `allowlist.generated.json`, `artifacts/`, `exports/`; `runs/<target>/store.db` holds events and findings; `runs/<target>/logs/` holds the latest run's logs.

**Isolation modes** (recorded per run, never compared across modes unknowingly): `fresh_objects` (plant per sequence; objects are left behind), `read_only` (S5 sends no writes; S7 sends reads only; Q-86); any other value is rejected (DR11). The mode comes from the configuration only; S4 never changes it. Benchmark runs reset every configuration to the same initial state on the lab side; the tool never triggers it.

**Testing:** stages tested directly with pytest against a temp target directory; one smoke test calls `main([...])` with `--dry-run`; later an end-to-end test against the custom mock with a fixture spec and HAR.


## 11.1 Stage interface and unbuilt stages (DR43)

The orchestrator (`runner.py`) can be built before the stages. Every stage is registered in `stages.py` under one interface, `run(ctx: RunContext) -> StageResult`; a stage that is not built yet is a stub whose `run` raises `NotImplementedError`.

- The entry point runs every stage in order from the first ([§11.3](entry-point.md)); the earlier stages' results are in the run folder when a later stub stops the run. The runner's `--from` / `--to` range stays for tests only.
- A stub that is called ends the run as `aborted`; it does not crash the process. The runner catches `NotImplementedError` and pushes `stop(stage_not_implemented, stage=<name>)`; any other stage exception pushes `stop(stage_error)`. The lifecycle then still completes: drain the writer, write `run.json` with the counts so far, export. [T] owner request 2026-12-15 (readable demo export).
- The abort reason is written to `run.json` `abort {reason, stage, at, control_seq}` (`run` 1.1.0, accepted 2026-12-15, Q-55).
