# Evaluation workflow

The evaluator keeps white-box truth under `evaluate/truth/`, raw execution evidence under `runs/`, and reports under `evaluate/results/`.

## 1. Build truth and a generated suite

Run commands from the repository root using the project environment (the YAML sources require PyYAML). Use a unique run ID and create the run directory first.

```bash
PYTHON=.venv/bin/python3
RUN_ID=custom-audit-001
mkdir -p "runs/$RUN_ID"
$PYTHON evaluate/run_pipeline.py --app custom --run-id "$RUN_ID" \
  --run-dir "runs/$RUN_ID" --enabled-flags NONE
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
  --run-dir "runs/$RUN_ID" --sessions "runs/$RUN_ID/sessions.jsonl" \
  --enabled-flags NONE
```

Use the actual runtime flag set. `NONE` means patched/default behavior; `ALL` or a comma-separated list means those flaws are enabled. The pipeline writes generated hypothetical cases to `runs/<run_id>/generated_suite/` and white-box truth to `evaluate/truth/<run_id>/`. Generated suites are input for execution, not execution evidence.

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
