# Source tree

Implementation of the tool described in `docs/Workflows/Architecture.md` and, per module, `docs/Workflows/Architecture/`.

```text
src/
  __main__.py              `python -m src`: calls cli.main
  cli.py                   entry point: `run --config --openapi --har --inventory [--dry-run]` (in-depth §11.3)
  pipeline/                orchestration (DR43)
    stages.py                stage order and registry; each stage is loaded when its turn comes
    runner.py                runs the stages, opens and finishes the run, writes the exports
    run_control.py           kill switch, throttle and stop state for the whole run
    context.py               RunContext and StageResult passed to every stage
  common/                  dependency-free shared code
    config.py                loads and validates config/<target>/config.yaml
    control.py               run-control signals and snapshot types
    types.py, ids.py, hashing.py, redaction.py, logging.py
  store/                   SQLite store and contract exports
    store.py, writer.py, schema.sql, models.py
    contracts.py, export.py  validation against docs/Contracts/ and run.json / events / findings export
  spec/
    loader.py                OpenAPI → NormalizedSpec
    analyzer/                S2: operations, fields, dependencies, flows
      stage.py               S2 stage wrapper
  allowlist/builder.py     S3: spec + config scope keys → allowlist.generated.json
  gateway/                 scope check only
    engine.py                decide(): host:port, method + path, excluded_operations, undocumented policy
    budgets.py               request cap and rate counter, used by client and the lab recorder
    kill_switch.py           file kill switch, used by the lab recorder
    rules.py, audit.py       unused leftovers (PR-27: move or remove)
  client/                  the only HTTP client
    gateway_client.py        run-control wait → decide() → dry run → write-ahead audit → send
    egress_guard.py          blocks any network access outside client (DR18)
  proxy/                   normalizer.py (request canonicalization), har_import.py, har_export.py
  ingest/                  S1: HAR adapter (har.py, base.py) and stage wrapper (stage.py)
  inventory/loader.py      actors, hosts and seed objects from inventory.yaml
  capture/                 optional crawler (DR23): crawler.py, launcher.py, unsafe_guard.py, field_access.js
  inference/               send_policy.py (fixed per-stage send rules); tagging.py, footprints.py
  control/                 kill_file.py (kill file, Ctrl-C/SIGTERM), review_queue.py
  planting/, model/, probes/, oracle/   S4, S6, S7, S8 interfaces
```

The lab mitmproxy recorder is not part of `src/`; it lives in `lab-apps/tools/recorder/`.

## Running the pipeline

The entry point is `src/cli.py` (design: `docs/Workflows/Architecture/pipeline/entry-point.md`).

### Install

Python 3.11 or newer. From the repository root:

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[test]"
```

### Command

```bash
python -m src run --config FILE --openapi FILE [--har FILE ...] --inventory FILE [--dry-run]
```

| Argument | Required | Meaning |
|---|---|---|
| `--config FILE` | yes | The central configuration file, `config/<target>/config.yaml`. The target, its host and port, and every other setting come from it. There is no host argument. |
| `--openapi FILE` | yes | The target's OpenAPI document (JSON or YAML). |
| `--har FILE` | no | A HAR capture to import. Repeat the flag for several files. Without it the pipeline works from the spec and inventory alone. |
| `--inventory FILE` | yes | `inventory/<target>/inventory.yaml` (actors, hosts, seed objects, sessions, `auth`; lab credentials allowed only as a session's `password` or `token`, DR51). |
| `--dry-run` | no | Sets `dry_run` for this run: `client` records each request as a `dry_run` event and sends nothing. |
| `--runs-root DIR` | no | Where run folders go. Default `runs`. |
| `--seed-id ID` | no | Seed label written into the run record. Default `post_capture`. |

There is no stage selection: every run starts at the first stage.

### Example 
- crAPI:
```bash
python3 -m src run --config config/crAPI/config.yaml --openapi lab-apps/crAPI/docs/openapi-spec/crapi-openapi-spec.json --inventory pipeline-test/crAPI/inventory.yaml --runs-root pipeline-test/crAPI/run-2/ --tls pipeline-test/crAPI/cert.pem --har pipeline-test/crAPI/burp_http.har --verbose
```
- Custom app:
```bash
python3 -m src run --config config/custom/config.yaml --openapi lab-apps/custom/docs/openapi.json --inventory inventory/custom/inventory.yaml --runs-root pipeline-test/custom/run-2/ --har pipeline-test/custom/burp_http.har --verbose
```

Output today:

```text
run 9096e18baa37497bb170ec754c523122: aborted
  stopped: stage_not_implemented at stage analyze
  run folder: runs/custom/9096e18baa37497bb170ec754c523122
  exports: runs/custom/9096e18baa37497bb170ec754c523122/exports
```

### What a run leaves behind

```text
runs/<target_id>/
  store.db                         SQLite store shared by the target's runs (events, findings, run records)
  <run_id>/
    config.snapshot.yaml           the configuration the run started from
    allowlist.generated.json       the allowlist built from the spec and the config's scope keys
    inputs.json                    paths and SHA-256 of the OpenAPI, HAR and inventory files
    artifacts/                     what each stage wrote (ingest_report.json, operations.json, ...)
    exports/
      run.json                     run record: status, abort reason and stage, hashes, counters
      events.jsonl                 every event of the run (imported HAR traffic included)
      findings.jsonl               findings (empty until the oracle exists)
      control.jsonl                run-control changes (stop, throttle)
```

The exports are written on every run, including a stopped one, and are checked against `docs/Contracts/`.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | `ok`: every stage finished |
| 1 | `degraded`: finished, but something was lost (for example a writer failure) |
| 2 | usage or configuration error: bad arguments, a missing input file, an invalid config or OpenAPI document; no run is started |
| 4 | `aborted`: the run stopped; `run.json` `abort.reason` says why (`stage_not_implemented`, `kill_switch`, `stage_error`, …) |

### Stopping a run

Press Ctrl-C (or send SIGTERM), or set `run_control.kill_file` in the config and create that file while the run is going. Each pushes `stop(kill_switch)`: the run ends at the next stage boundary or before the next request, `run.json` records `abort.reason = kill_switch`, and the exports are still written (exit code 4).
