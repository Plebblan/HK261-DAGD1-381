# custom_1 Cyber Range (TenantDesk + ShopFlow)

Per-app artifacts for the two synthetic apps in `lab-apps/custom_1`. Shared taxonomy:
`docs/Taxonomy/families.yaml` (F1 same-tenant object, F2 function, F3 property R/W, F4 tenant isolation, F5 state transition).

| Path | Purpose |
|---|---|
| `model/rso_custom.yaml`, `workflows/workflows_custom.yaml`, `seed/objects_custom.json` | RSO model, business workflows, seeded objects |
| `access_policy_custom.yaml` | Intended authorization per operation (role, relation, state, field sets) for both apps, keyed by `METHOD path` like the RSO; lists unplanted deviations DEV-01/02 |
| `business_state_graph_custom.yaml` | State machines and invariants (ticket, document, order, refund, coupon); transitions mirror `workflows_custom.yaml` and the code's tables |
| `flaw_catalog_custom.yaml` | Index of the 31 planted flaws by flag: code location, policy rule, invariant, actors, out-of-scope list |
| `ground_truth/ground_truth.yaml` | **Single source of truth.** 31 planted cases + 12 benign, using taxonomy family ids, oracle types, per-family evidence fields and decisions D1-D5 |
| `ground_truth/planted_cases_custom.csv`, `schema/ground_truth.schema.json` | Flat export of the above (regenerate if the YAML changes) |
| `traces/*.json` | Valid-sequence trace scripts (one per workflow group), same step DSL as `lab-apps/custom` |
| `lab-apps/tools/recorder/run.py` | Shared reverse-proxy entry point used directly for both targets with target-specific config and run-scoped allowlists |
| `run_trace.py` | Replays a trace over HTTP **through the gateway** (stdlib only); `--direct` bypasses it for debugging |
| `coverage.py` | Phase-1 coverage metrics from run-scoped Store traces (`runs/<target>/<run-id>/trace.jsonl`) -> `reports/coverage_report.json` |
| `rangelib.py` | RSO route matching / object ids shared by the two scripts |
| `replay_ground_truth.py` | Replays every ground-truth case in-process: vulnerable build (only its flag on) vs patched twin |
| `validate_custom.py` | Static consistency checks (model, taxonomy conformance, valid-sequence conformance) |

## Ground truth (taxonomy-based)

Each planted case has exactly one primary `family` (D1) plus optional `secondary_families`, the `oracle_type`
that the taxonomy assigns to that family, and the family's evidence fields (`object_id_origin`,
`role_matrix_cell`, `allowed_field_set` / `restricted_properties`, `actor_tenant_id` / `object_tenant_id`,
`attempted_edge` / `violated_invariant`). Safe outcomes are a set of statuses (D3). `vulnerable_if` is the
machine-checkable form of `observed_when_enabled`.

| Family | Cases |
|---|---|
| F1 | AUTHZ-101, 103, 116, 201, 203 |
| F2 | AUTHZ-108, 109, 110, 206, 207, 208 |
| F3 | AUTHZ-104, 105, 106(R), 107(R), 204, 205, 214(R) |
| F4 | AUTHZ-102, 111, 115, 117, 202, 213 |
| F5 | AUTHZ-112, 113, 114, 209, 210, 211, 212 |

Changes versus the old CSV: families were `BOLA/TENANT/BOPLA/BFLA/WORKFLOW` and several oracle labels did not
match the taxonomy (e.g. TD-03 and TD-15 used `state_invariant`); they now follow `families.yaml`.
Case ids and flags are unchanged. Every case now carries `policy_ref` (rule in the access policy) and, for F5, `invariant_id` / `transition_ref` (state graph). Anonymous (D2) is covered by BENIGN-106 / BENIGN-206.

## Valid-sequence traces

Every request step marked `wf` is one step of `workflows_custom.yaml`; `validate_custom.py` simulates the
state machine (role, pre-state, post-state) so an out-of-order trace is rejected. Ground-truth probes
(`case_id`) are interleaved at the point where the object is in the required state. Traces run against the
patched twin (`ENABLED_FLAWS=NONE`) and expect every probe to be denied; run a single flag to see it fire.

## Running through the shared OpenAPI-driven proxy

RunTrace sends traffic to the **shared gateway process** in `lab-apps/tools/recorder/run.py`.
There is no per-app gateway launcher or policy engine. Start one shared proxy
process per target/run, using that target's config, generated allowlist, run
directory and listener port.

Start the patched lab twins from the repository root:

```bash
TD_ENABLED_FLAWS=NONE SF_ENABLED_FLAWS=NONE \
  docker compose -f lab-apps/docker-compose.yml --profile custom up --build -d tenantdesk shopflow
```

The trace runner is separate from vulnerability activation:

- Trace JSON `"flags": "disabled"` means run the trace against the patched
  target: none of the vulnerability IDs mapped to that trace may be active.
- Trace JSON `"flags": "enabled"` means run a differential test: at least one
  vulnerability ID mapped to that trace must be active. You can enable one
  selected ID or several; the runner checks the live `/_lab/health` response.
- Missing `flags` defaults to `disabled`. Invalid values fail before reset
  or any mutating trace request.
- `TD_ENABLED_FLAWS` / `SF_ENABLED_FLAWS` control the actual vulnerabilities
  loaded by the app container. Values are `ALL`, `NONE`, or comma-separated
  IDs such as `TD-03,TD-12` and `SF-02,SF-09`. Changing these variables
  requires recreating the corresponding container.

To activate a specific flaw for a differential test, for example TD-03:

```bash
TD_ENABLED_FLAWS=TD-03 docker compose -f lab-apps/docker-compose.yml \
  --profile custom up -d --force-recreate tenantdesk
```

For a patched baseline, use `TD_ENABLED_FLAWS=NONE` and
`SF_ENABLED_FLAWS=NONE`. The `flags` field does not change the app
configuration; it declares which runtime vulnerability state RunTrace expects
and validates against `/_lab/health`.

### TenantDesk

Terminal 1 — create the run and build the allowlist:

```bash
export RUN_ID="$(python -c 'import uuid; print(uuid.uuid4().hex)')"
export RUN_DIR="runs/tenantdesk/$RUN_ID"
mkdir -p "$RUN_DIR"
curl -fsS http://127.0.0.1:8001/openapi.json -o "$RUN_DIR/openapi.json"
python -m src.allowlist.builder \
  --openapi "$RUN_DIR/openapi.json" \
  --config config/tenantdesk/config.yaml \
  --output "$RUN_DIR/allowlist.generated.json"
```

Terminal 1 — start the shared gateway directly (keep it running):

```bash
PYTHONPATH=lab-apps/tools python -m recorder.run \
  --allowlist "$RUN_DIR/allowlist.generated.json" \
  --config config/tenantdesk/config.yaml \
  --run-dir "$RUN_DIR" --run-id "$RUN_ID" \
  --openapi "$RUN_DIR/openapi.json" \
  --listen-host 127.0.0.1 --listen-port 8101
```

Terminal 2 — run the enabled TenantDesk traces using the same run ID and
directory:

```bash
python lab-apps/custom_1/cyber-range/run_trace.py \
  lab-apps/custom_1/cyber-range/traces/trace_td_01_ticket_lifecycle.json \
  lab-apps/custom_1/cyber-range/traces/trace_td_02_document_review.json \
  --run-id "$RUN_ID" --run-dir "$RUN_DIR"
```

### ShopFlow

Terminal 1 — create a separate run and build its allowlist:

```bash
export RUN_ID_SF="$(python -c 'import uuid; print(uuid.uuid4().hex)')"
export RUN_DIR_SF="runs/shopflow/$RUN_ID_SF"
mkdir -p "$RUN_DIR_SF"
curl -fsS http://127.0.0.1:8002/openapi.json -o "$RUN_DIR_SF/openapi.json"
python -m src.allowlist.builder \
  --openapi "$RUN_DIR_SF/openapi.json" \
  --config config/shopflow/config.yaml \
  --output "$RUN_DIR_SF/allowlist.generated.json"
```

Terminal 1 — start the shared gateway directly:

```bash
PYTHONPATH=lab-apps/tools python -m recorder.run \
  --allowlist "$RUN_DIR_SF/allowlist.generated.json" \
  --config config/shopflow/config.yaml \
  --run-dir "$RUN_DIR_SF" --run-id "$RUN_ID_SF" \
  --openapi "$RUN_DIR_SF/openapi.json" \
  --listen-host 127.0.0.1 --listen-port 8102
```

Terminal 2 — run the enabled ShopFlow traces:

```bash
python lab-apps/custom_1/cyber-range/run_trace.py \
  lab-apps/custom_1/cyber-range/traces/trace_sf_01_order_fulfilment.json \
  lab-apps/custom_1/cyber-range/traces/trace_sf_02_refund_and_coupon.json \
  --run-id "$RUN_ID_SF" --run-dir "$RUN_DIR_SF"
```

### Trace flag behavior

Each trace declares its expected target mode using the top-level `flags`
field:

- `"disabled"` (or boolean `false`): patched run; all vulnerability IDs
  mapped to that trace in `ground_truth.yaml` must be off.
- `"enabled"` (or boolean `true`): differential run; at least one mapped
  vulnerability ID must be on. Enable the exact ID you want to investigate
  with `TD_ENABLED_FLAWS` or `SF_ENABLED_FLAWS`.
- If the field is absent, the runner defaults to `disabled`.
- Any other value is rejected.

The runner checks `/_lab/health` **before reset**, so a mismatch fails early
without changing the target's seeded state. The check is scoped to the IDs
mapped to that trace, not every vulnerability in the app.

When a trace sequence is complete, stop its gateway process with Ctrl-C. The
run directory contains `run.json`, `openapi.json`,
`allowlist.generated.json`, `evidence.sqlite3`, `trace.jsonl`,
`trace.har`, `runtrace.json`, and per-trace JSON evidence under
`runtrace/`.

Run coverage from the repository root, passing the two run-local trace logs:

```bash
python lab-apps/custom_1/cyber-range/coverage.py \
  --log "$RUN_DIR_TD/trace.jsonl" \
  --log "$RUN_DIR_SF/trace.jsonl" \
  --evidence-dir runs \
  --fail-on-kpi
```

Then run static and ground-truth checks:

```bash
python lab-apps/custom_1/cyber-range/validate_custom.py
python lab-apps/custom_1/cyber-range/replay_ground_truth.py
python -m pytest tests -q
```

The proxy records both forwarded and blocked requests. Coverage uses only
forwarded requests for operation/workflow/provenance metrics, but reports
gateway denials separately. Anonymous and undocumented denials are retained
in `trace.jsonl`; they are not silently dropped. `--direct` is a debug-only
bypass and must never be used for KPI runs.

The gateway only checks scope (host:port, method + path against the allowlist
built from the OpenAPI document and `config.yaml`); approval patterns and
declared destructiveness were deleted (owner ruling 2026-12-16). Effect tags of
the lab operations are lab ground truth in `ground_truth/effect_tags.yaml`. The gateway is not the authorization oracle:
ground truth and business-state invariants remain separate inputs used only
by evaluation.

## Coverage metrics

Defined in the `coverage.py` docstring (fixed before results; see `docs/GroundTruth_Metrics_Coverage.md`): operation, workflow
(every step valid, state-checked, in one sequence), state-transition, invalid-edge probe, role/object-pair (meaningful and raw
universes), valid-sequence rate, provenance rate, planted/benign case coverage, safety-gate violations. Do not change a
definition after looking at a report; bump `METRICS_VERSION` and record why.


## Normalized testcase and evaluation metrics (v2.1)

OpenAPI remains the operation/schema source for each app; no separate API Discovery Engine is added.

- Runtime testcase schema: \`templates/normalized_testcase.schema.json\`
- Private normalized GT schema: \`schema/normalized-eval-case.schema.json\`
- Ground-truth converter: \`scripts/normalize_ground_truth.py\`
- BOLA + RSO evaluator: \`scripts/evaluate_metrics.py\`
- Metric definitions and priorities: [docs/Normalized_Evaluation_Metrics_v2.md](../../../docs/Normalized_Evaluation_Metrics_v2.md)

Normalize the current splits separately from the repository root:

\`\`\`bash
python lab-apps/custom_1/cyber-range/scripts/normalize_ground_truth.py \\
  --input lab-apps/custom_1/cyber-range/ground_truth/ground_truth.yaml \\
  --output evaluation/private/custom_1.development.jsonl --split development

python lab-apps/custom_1/cyber-range/scripts/normalize_ground_truth.py \\
  --input lab-apps/custom_1/cyber-range/ground_truth/ground_truth.yaml \\
  --output evaluation/private/custom_1.held-out.jsonl --split held-out
\`\`\`

Normalized GT contains private labels and must never be supplied to testcase generation,
planning, inference or execution. The current split is app-correlated (TenantDesk is
development; ShopFlow is held-out), so interpret it as cross-app transfer, not
stratified unseen-case evaluation.

## Normalized evaluation suite

The suite compiler, RSO/Flow schemas, runtime-session input contract, commands, metric priority and HTML human-review report are documented in [Normalized Evaluation Suite and Metrics](../../../docs/Normalized_Evaluation_Metrics_v2.md). Start from `templates/evaluation_suite.template.yaml`; never put credentials or ground-truth labels in runtime session input.


## Redirect safety

RunTrace's HTTP clients disable automatic `urllib` redirect following. A 3xx is returned to the caller; any follow-up must be validated and sent as a new request through the loopback gateway so it receives a fresh allowlist decision and audit record. See [redirect handling and test coverage](../../../docs/Normalized_Evaluation_Metrics_v2.md#redirect-handling-in-runtrace).


### RunTrace pacing and login diagnostics

RunTrace paces HTTP requests at 0.15 seconds by default to stay below the
shared Gateway's sliding-window rate budget. Set `RUNTRACE_REQUEST_INTERVAL`
(in seconds) if the target config uses a different `rate_per_second`. Failed
logins include their HTTP status and redacted response payload; dependent actor
steps stop with the original login failure instead of a misleading “uses actor
before login” message.
