# 11.3 Entry point (`src/cli.py`)

[Architecture index](../../architecture_indepth.md)

**Purpose.** One command that runs the whole pipeline for a target, from the first stage, while some stages are still stubs. It adds no run semantics: at the first unbuilt stage the stub raises `NotImplementedError`, the run stops and the process exits. Everything the earlier stages produced is already in the run folder and the store, and the export is written as usual ([§11.1](README.md)). [T] DR43; owner rulings 2026-12-15 and 2026-12-16 (Q-70).

**Invocation.** `python -m src run --config FILE --openapi FILE --har FILE [--har FILE …] --inventory FILE [--dry-run]`, also installed as `hk261 run …` (`[project.scripts] hk261 = "src.cli:main"`). Both call `main(argv) -> int`.

| Argument | Meaning |
|---|---|
| `--config FILE` | required; the central configuration file ([§12](../configuration.md)). The target, its hosts and ports and every other setting come from it; the run folder is `runs/<target_id>/<run_id>/` |
| `--openapi FILE` | required; the OpenAPI document |
| `--har FILE` | one or more HAR captures (may be omitted: the pipeline runs on the spec and inventory alone) |
| `--inventory FILE` | required; `inventory.yaml` |
| `--dry-run` | optional; overrides `dry_run` for this run (`client` records `dry_run` events and sends nothing, [§5.2](../client/README.md)) |

No host argument: the host is in the configuration file (owner ruling 2026-12-16). There is no stage selection (`--from`, `--to`) and no per-stage command: every run starts at `ingest`, and the run folder already holds the results of the stages that ran. No `--profile` either: the gateway profile is chosen by the stage (`scope_only` for the crawl stage, `strict` otherwise; DR23). The runner's own `select()` keeps its range arguments for tests only.

**What `main` does.** Parse arguments → load and validate the configuration file (fails closed) → build the `RunContext` (run id, run folder, store, writer, `client` and `RunControl`) → `PipelineRunner(ctx).run()` → print status, abort reason and stage, export folder → return the exit code. No stage logic in the CLI.

**Exit codes.** 0 `ok`; 1 `degraded`; 2 usage error or invalid configuration (no run started); 4 `aborted`, reason in `run.json` `abort.reason` (`stage_not_implemented` while stages are unbuilt; also `kill_switch`, `stage_error`, …).

**Sketch** (structure only):

```python
# src/__main__.py
from src.cli import main; raise SystemExit(main())

# src/cli.py
def main(argv=None) -> int:
    args = parse(argv)                          # run --config --openapi --har… --inventory [--dry-run]
    cfg = load_config(args.config, dry_run=args.dry_run)   # ConfigError → 2
    outcome = PipelineRunner(build_context(cfg, inputs=args)).run()   # all stages, in STAGE_ORDER
    print_summary(outcome)
    return {"ok": 0, "degraded": 1, "aborted": 4}[outcome.status]
```

**Tests.** With every stage a stub: exit 4, `run.json` `abort.reason = stage_not_implemented`, `abort.stage = ingest`, export folder present. With `ingest` faked as built: its outputs are in the run folder and `abort.stage = crawl` or the next stub. Invalid config: exit 2, no run record. The CLI imports no HTTP library.

**Build order.** Can be built now: it needs only the runner, `RunControl`, the store and config validation, which exist.
