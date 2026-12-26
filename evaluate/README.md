# Evaluation workflow

The evaluator keeps white-box truth under `evaluate/truth/`, raw execution evidence under `runs/`, and reports under `evaluate/results/`.

## 1. Build truth and a generated suite

Run commands from the repository root using the project environment (the YAML sources require PyYAML). Use a unique run ID and create the run directory first.

```bash
PYTHON=.venv/bin/python3
RUN_ID=custom-audit-001
mkdir -p "runs/$RUN_ID"
$PYTHON evaluate/run_pipeline.py --app custom --run-id "$RUN_ID" \
  --run-dir "runs/$RUN_ID"
```

crAPI has static catalog truth and does not use runtime flaw flags:

```bash
PYTHON=.venv/bin/python3
RUN_ID=crapi-audit-001
mkdir -p "runs/$RUN_ID"
$PYTHON evaluate/run_pipeline.py --app crapi --run-id "$RUN_ID" \
  --run-dir "runs/$RUN_ID"
```

TenantDesk and Shopflow share the `custom_1` adapter. Provide session metadata as JSONL; include actor and opaque session references only, never credentials or bearer tokens.

```bash
PYTHON=.venv/bin/python3
RUN_ID=custom1-audit-001
mkdir -p "runs/$RUN_ID"
cat > "runs/$RUN_ID/sessions.jsonl" <<'JSONL'
{"app":"tenantdesk","actor_id":"actor-amy","session_id":"opaque-td-session","active":true}
{"app":"shopflow","actor_id":"actor-cathy","session_id":"opaque-sf-session","active":true}
JSONL
$PYTHON evaluate/run_pipeline.py --app custom_1 --run-id "$RUN_ID" \
  --run-dir "runs/$RUN_ID" --sessions "runs/$RUN_ID/sessions.jsonl"
```

If neither `--enabled-flags` nor run metadata is supplied, all planted flags default to `ALL`. Explicit CLI flags take precedence over run metadata; metadata takes precedence over the default. Pass `--enabled-flags NONE` for a patched/control run, or a comma-separated list to evaluate a subset. The pipeline writes generated hypothetical cases to `runs/<run_id>/generated_suite/` and white-box truth to `evaluate/truth/<run_id>/`. Generated suites are input for execution, not execution evidence.

## Evaluate a supplied test suite

`build_suite_ground_truth.py` accepts a universal test-suite JSON and emits
ground truth only for its cases. Known IDs are resolved against the app's
catalog and canonical ground truth; flag values default to `ALL`. Unmatched
cases use the suite's `expected.ground_truth` as provisional labels and are
marked for review. A suite label that conflicts with a canonical label does
not override the canonical source.

```bash
PYTHON=.venv/bin/python3
$PYTHON evaluate/build_suite_ground_truth.py \
  --suite runs/<run_id>/suite.json \
  --out runs/<run_id>/ground_truth.jsonl
```

To score a completed suite, include boolean `result.finding` values in its
cases or pass detector findings separately. Optional forwarded events supply
probe-coverage evidence. This command writes a per-run metric, appends one
history record per flaw evaluation, and refreshes the cross-app summary:

```bash
$PYTHON evaluate/evaluate_suite.py \
  --suite runs/<run_id>/suite.json --run-id <unique-run-id> \
  --events runs/<run_id>/events.jsonl
```

Use a new run ID for each reassessment. `evaluate/reevaluation_history.jsonl`
retains each app/case/run result; `evaluate/metrics_summary.json` counts each
catalog flaw once and reports the latest recorded outcome per flaw, so repeated
evaluations do not inflate the denominator. Current planted-flaw inventory is
Custom 30, crAPI 9, TenantDesk 17, and Shopflow 14 (70 total); the combined
`custom_1` catalog is a shared index and is not counted a second time.

## 2. Score observed runs

After executing the suite, save detector findings and gateway events as JSONL. Findings need `app`, `case_id` (or `matched_case_id`), and `is_finding`; events should carry `app`, `case_id` (or `x-lab-case-id`), and a forwarded/valid verdict for probe coverage.

For the shared TenantDesk/Shopflow truth file, run scoring once per app. The `--app` filter prevents findings from another app from becoming orphan false positives.

```bash
PYTHON=.venv/bin/python3
RUN_ID=custom1-audit-001
APP=tenantdesk
GT="evaluate/truth/$RUN_ID/ground_truth.jsonl"
FINDINGS="runs/$RUN_ID/findings.jsonl"
EVENTS="runs/$RUN_ID/events.jsonl"
OUT="evaluate/results/$RUN_ID/$APP"
mkdir -p "$OUT"
$PYTHON lab-apps/custom_1/cyber-range/scripts/evaluate_metrics.py \
  --ground-truth "$GT" --findings "$FINDINGS" --events "$EVENTS" \
  --split all --app "$APP" --out "$OUT/metrics.json"
$PYTHON lab-apps/custom_1/cyber-range/scripts/render_evaluation_report.py \
  --metrics "$OUT/metrics.json" --findings "$FINDINGS" --ground-truth "$GT" \
  --rso-truth "evaluate/truth/$RUN_ID/rso_truth.jsonl" \
  --flow-truth "evaluate/truth/$RUN_ID/flow_truth.jsonl" \
  --app "$APP" --run-id "$RUN_ID" \
  --html "$OUT/report.html" --review-queue "$OUT/negative_review.jsonl"
```

Repeat with `APP=shopflow` for its own report and review queue. For Custom and crAPI, use their adapter outputs as ground truth:

```bash
PYTHON=.venv/bin/python3
RUN_ID=custom-audit-001
APP=custom
GT="evaluate/truth/$RUN_ID/$APP/flaw_truth.jsonl"
OUT="evaluate/results/$RUN_ID/$APP"
mkdir -p "$OUT"
$PYTHON lab-apps/custom_1/cyber-range/scripts/evaluate_metrics.py \
  --ground-truth "$GT" --findings "runs/$RUN_ID/findings.jsonl" \
  --events "runs/$RUN_ID/events.jsonl" --split all --app "$APP" \
  --out "$OUT/metrics.json"
$PYTHON lab-apps/custom_1/cyber-range/scripts/render_evaluation_report.py \
  --metrics "$OUT/metrics.json" --findings "runs/$RUN_ID/findings.jsonl" \
  --ground-truth "$GT" --app "$APP" --run-id "$RUN_ID" \
  --html "$OUT/report.html" --review-queue "$OUT/negative_review.jsonl"
```

Use the same commands with `APP=crapi` and its run ID. Omit `--events` when no event file exists; probe coverage and true-negative counts then remain unavailable.

## 3. Review negative cases

Each app report is saved to `evaluate/results/<run_id>/<app>/report.html`. Its `negative_review.jsonl` retains benign cases, unmatched or negative findings, missed positive cases, and expected RSO denials. The renderer merges by `review_id` and preserves existing review decisions; update `status`, `decision`, `reviewer`, and `note` when adjudicating.

The editable suite template documents the per-case result and review fields in [templates/README.md](templates/README.md). Do not place secrets in suite inputs or evidence artifacts.

## ShopFlow baseline campaign

Run the API only through the loopback gateway on port 8102. The target must be the disposable ShopFlow lab; the gateway run ID used below must match the one passed to `recorder.run`. Keep one gateway run per campaign so its SQLite/JSONL evidence is isolated.

### B2 role matrix and B3 random stateless

These built-in runners use only the public ShopFlow OpenAPI and synthetic seeded actors. They issue GET requests only, so they do not need target resets. B2 checks the seeded roles against known order IDs and role-gated read operations. B3 randomly chooses OpenAPI GET operations and path IDs with a reproducible seed.

```bash
PYTHON=.venv/bin/python3
RUN_ID=shopflow-baseline-001
SPEC="runs/shopflow/$RUN_ID/openapi.json"
$PYTHON scripts/shopflow_baseline.py --baseline B2 --run-id "$RUN_ID" \
  --openapi "$SPEC" --out-dir "runs/shopflow/$RUN_ID/baselines/B2" --budget 100
$PYTHON scripts/shopflow_baseline.py --baseline B3 --run-id "$RUN_ID" \
  --openapi "$SPEC" --out-dir "runs/shopflow/$RUN_ID/baselines/B3" \
  --seed 1 --budget 100
```

The raw request/response evidence and summary are written under each baseline directory. The gateway exports `trace.jsonl` and `trace.har` when stopped cleanly with Ctrl-C. Login credentials are synthetic lab credentials; they are not written to the per-request evidence.

### B1, B4 and B5

B1 is the WSTG manual checklist and requires reviewer decisions; it cannot produce an automated fuzz run. Build its checklist from the public gateway policy:

```bash
PYTHON=.venv/bin/python3
$PYTHON scripts/build_shopflow_b1_checklist.py --out \
  runs/shopflow/<run_id>/baselines/B1/manual_checklist.jsonl
```

For B4 and B5 use the repository wrappers below. They target only the gateway at `http://127.0.0.1:8102`, use the captured OpenAPI file, and save native tool reports alongside gateway evidence. Do not point them directly at port 8002. B4 runs Schemathesis in negative mode against GET operations; B5 runs EvoMaster black-box mode with dynamic synthetic-role login and resets the disposable target before and after the campaign.

```bash
PYTHON=.venv/bin/python3
RUN_DIR="runs/shopflow/<run_id>"
$PYTHON scripts/run_schemathesis_shopflow.py --run-id <run_id> \
  --openapi "$RUN_DIR/openapi.json" \
  --out-dir "$RUN_DIR/baselines/B4" --seed 42 --max-examples 3
$PYTHON scripts/run_evomaster_shopflow.py --run-id <run_id> \
  --openapi "$RUN_DIR/openapi.json" \
  --out-dir "$RUN_DIR/baselines/B5" --jar <path-to-evomaster.jar> \
  --duration 10s --rate-per-minute 300
```

After stopping the gateway, map each automated baseline's captured requests to held-out cases. This step reads ground truth and must remain offline:

```bash
PYTHON=.venv/bin/python3
RUN_DIR="runs/shopflow/<run_id>"
$PYTHON evaluate/score_shopflow_baseline.py --baseline B2 \
  --gateway-events "$RUN_DIR/trace.jsonl" \
  --out-dir "$RUN_DIR/baselines/B2/scored"
# Repeat for B3 and B4. For B5, use that campaign's own gateway trace and B5 output directory.
$PYTHON lab-apps/custom_1/cyber-range/scripts/normalize_ground_truth.py \
  --input lab-apps/custom_1/cyber-range/ground_truth/ground_truth.yaml \
  --output "$RUN_DIR/ground_truth_heldout.jsonl" --split held-out --app shopflow
$PYTHON lab-apps/custom_1/cyber-range/scripts/evaluate_metrics.py \
  --ground-truth "$RUN_DIR/ground_truth_heldout.jsonl" \
  --findings "$RUN_DIR/baselines/B2/scored/findings.jsonl" \
  --events "$RUN_DIR/baselines/B2/scored/events_mapped.jsonl" \
  --app shopflow --split held-out --out "$RUN_DIR/baselines/B2/scored/metrics.json"
```

The scorer keeps all captured requests for request-cost metrics and attaches a ground-truth case ID only for a unique actor/method/path join. Its default flag set is `ALL`; pass the actual runtime flag set from ShopFlow's `/_lab/health` response when it differs. The resulting `findings.jsonl` is labeled by the shared offline ground-truth oracle, not by the baseline's native alert logic. For B5, retain EvoMaster's native `generated_tests/report.json` metrics separately and review each fault category against the run's enabled flags; schema/HTTP conformance faults are not automatically planted-flaw detections. Treat these pilot outputs as execution evidence; the registered experiment in Evaluation.tex still requires fresh reset instances, paired patched controls for false-positive measurement, and at least 10 seeds per configuration before aggregate precision/recall/FPR claims.
