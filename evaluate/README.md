# Offline evaluation

`trace_run.py` evaluates saved run exports only. It reads `exports/run.json`,
`exports/findings.jsonl`, and `exports/events.jsonl`, then checks findings
against the app flaw catalog and access policy. It does not send requests or
replay a test against the target.

## Run

Run from the repository root:

```bash
.venv/bin/python3 evaluate/trace_run.py \
  --run-dir pipeline-test/crAPI/run-2/crapi/<run-id>
```

The default flag set is `ALL`. For a control comparison, pass
`--enabled-flags NONE`; for a subset, pass comma-separated flag IDs. crAPI uses
static catalog truth and has no runtime feature-flag set. YAML catalogs and
policies require the project dependency PyYAML.

## Outputs

The per-run report is written to `<run-dir>/exports/evaluation.json`. If a
finding is supported by its saved attack/baseline evidence and policy rule, the
first correct case is also written to
`<run-dir>/exports/reconstructed_test.json`. This is a credential-free test
description reconstructed from existing events; the evaluator does not execute
it.

Metrics are isolated by app and metric:

```text
evaluate/results/<app>/precision/{history.jsonl,latest.json}
evaluate/results/<app>/recall/{history.jsonl,latest.json}
evaluate/results/<app>/f1/{history.jsonl,latest.json}
```

Supported app directories are `crapi`, `custom`, `tenantdesk`, and `shopflow`.
Each history is append-only and retains repeated findings and repeated
evaluation runs. `latest.json` is the most recent metric record for that app.

## Metric definitions

- **Precision** = correct finding occurrences / (correct + incorrect finding
  occurrences). Repeated findings count repeatedly. Inconclusive findings are
  excluded from the denominator.
- **Recall** = distinct enabled flaw IDs with at least one correct finding /
  all enabled in-scope flaw IDs. Repeated findings of one flaw do not increase
  recall.
- **F1** = harmonic mean of precision and recall. It is unavailable when either
  input is unavailable or both are zero.

## Current limits

The checker matches findings to catalog flaws using family, method, and route
template, and verifies the saved attack event against its owner-baseline event
and policy rule. It derives `same_tenant_non_owner` or `cross_tenant` only when
the saved actor and object tenant values are present. Missing tenant context is
reported as inconclusive; the evaluator does not infer tenant membership.
Missing or ambiguous catalog/policy evidence is reported as incorrect or
inconclusive rather than guessed. Runnable offline fixtures, including a
tenant-aware ShopFlow case, are in [`mock_suite/`](mock_suite/README.md).
