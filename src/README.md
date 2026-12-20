# Source tree

Implementation of the tool described in `docs/Workflows/Architecture.md` and `docs/Workflows/architecture_indepth.md`.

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

The entry point is `src/cli.py` (design: `docs/Workflows/architecture_indepth.md` §11.3).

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
| `--inventory FILE` | yes | `config/<target>/inventory.yaml` (actors, hosts, seed objects, sessions, `auth`; lab credentials allowed only as a session's `password` or `token`, DR51). |
| `--dry-run` | no | Sets `dry_run` for this run: `client` records each request as a `dry_run` event and sends nothing. |
| `--runs-root DIR` | no | Where run folders go. Default `runs`. |
| `--seed-id ID` | no | Seed label written into the run record. Default `post_capture`. |

There is no stage selection: every run starts at the first stage.

### Domain-map-assisted payload linking

At ingest, the pipeline seeds a run-scoped map from
`docs/api-domain-map.yaml` (or `domain_map_registry` in the run config) and
adds API fields observed in matched HAR events. OpenAPI tags group APIs into
domains; when tags are absent, the first meaningful resource path segment is
used. The plant stage reads `artifacts/domain-map.yaml`, then merges metadata
from successful runtime create/readback requests as the run proceeds. The
shared registry is not modified. You can also prepopulate it with GET response
examples (source fields) and POST/PUT/PATCH request-body examples (target
fields) using the update script:

```bash
python -m pip install -e ".[semantic]"
python scripts/update_api_domain_map.py \
  --input path/to/get-user.yaml \
  --registry docs/api-domain-map.yaml
python scripts/update_api_domain_map.py \
  --input path/to/post-report.yaml \
  --registry docs/api-domain-map.yaml
```

Payload linking is applied only when the imported HAR shows the same actor
sending an exact response value into the mapped request-body field, and the
value types are compatible. Otherwise the existing HAR/schema filler is used.
The map persists field metadata and value shapes, never example scalar values;
map examples are never copied into generated requests. See
[`../docs/api-domain-mapping.md`](../docs/api-domain-mapping.md) for the input
format. To use another registry, set `domain_map_registry` in the run config.

### Example (custom app)

```bash
python -m src run \
  --config config/custom/config.yaml \
  --openapi lab-apps/custom/docs/openapi.json \
  --inventory config/custom/inventory.yaml \
  --har path/to/capture.har \
  --dry-run
```

### Example (local crAPI with domain map)

Start the crAPI lab at `https://127.0.0.1:8443`, then run from the repository
root. The command sends requests to that local target. Add `--dry-run` to
check the pipeline without sending requests; dry-run does not exercise runtime
payload linking.

The pipeline's egress guard blocks model downloads while a run is active. Cache
the model once beforehand, outside the pipeline run:

```bash
uv run --extra semantic -- python -c \
  'from sentence_transformers import SentenceTransformer; from src.spec.analyzer.domain_map import DEFAULT_MODEL; SentenceTransformer(DEFAULT_MODEL)'
```

```bash
uv run --extra semantic --with exrex -- python -m src run \
  --config config/crAPI/config.yaml \
  --openapi lab-apps/crAPI/docs/openapi-spec/crapi-openapi-spec.json \
  --har pipeline-test/crAPI/burp_http.har \
  --inventory pipeline-test/crAPI/inventory.yaml \
  --tls /tmp/crapi-seed-run/services/web/certs/crapi.crt \
  --runs-root runs
```

This command seeds its run-scoped map from `docs/api-domain-map.yaml` unless
`domain_map_registry` is set in `config/crAPI/config.yaml`, then adds matched
HAR APIs. If the HAR has no matching same-actor value flow, the domain map will not
change generated payloads. Each invocation gets a new run ID; outputs are
written under `runs/crapi/<run_id>/`.
The pipeline uses the multilingual Sentence Transformers ranker for domain-map
candidates. The `semantic` extra installs the library; pipeline runs load the
model from cache only and will fail clearly if the pre-cache step was skipped.

The run status and any abort reason are recorded in
`runs/crapi/<run_id>/exports/run.json`.

### What a run leaves behind

```text
runs/<target_id>/
  store.db                         SQLite store shared by the target's runs (events, findings, run records)
  <run_id>/
    config.snapshot.yaml           the configuration the run started from
    allowlist.generated.json       the allowlist built from the spec and the config's scope keys
    inputs.json                    paths and SHA-256 of the OpenAPI, HAR and inventory files
    artifacts/                     what each stage wrote (domain-map.yaml, ingest_report.json, operations.json, ...)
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
