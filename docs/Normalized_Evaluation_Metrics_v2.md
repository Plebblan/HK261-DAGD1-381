# Evaluation Suite, Normalization and Metrics

## Purpose and boundaries

This document defines how to author a bounded evaluation suite, compile runtime sessions into **Role–Session–Object (RSO)** cases, normalize ordered business flows, and evaluate detector outputs. RSO means **Role–Session–Object**, not resource-scope ownership. A session is a first-class input obtained from the system's session manager or a sanitized session export. Only an opaque session reference and actor binding may leave the runtime; tokens, cookies, passwords and authorization headers must never be exported.

The suite compiler is a contract builder, not a vulnerability detector. It derives expected access from the intended access policy, seeded actor/object ownership and tenant data. Conditional policy rules become `expected_access: null` and require review; unknown is not deny. Planted vulnerability labels remain in the evaluator-only ground truth and are never passed to the generator or runtime.

## Artifacts

| Artifact | Path | Purpose |
|---|---|---|
| Suite authoring template | `templates/evaluation_suite.template.yaml` | Example runtime sessions, inputs and candidate metadata |
| RSO schema | `schema/normalized-rso-case.schema.json` | One session × operation × applicable seeded object decision |
| Flow schema | `schema/normalized-flow-contract.schema.json` | Ordered steps, state edges, invariants and same-object lineage |
| Compiler | `scripts/build_evaluation_suite.py` | Build normalized RSO and Flow JSONL plus manifest |
| GT normalizer | `scripts/normalize_ground_truth.py` | Private evaluator-only labelled cases |
| Evaluator | `scripts/evaluate_metrics.py` | Case, RSO relation and supplied Flow metrics |
| HTML report | `scripts/render_evaluation_report.py` | Positive/negative report and persistent review queue |

## Runtime session contract

Input is JSONL, one object per session:

```json
{"app":"tenantdesk","session_id":"opaque-session-ref-001","actor_id":"actor-amy","active":true}
```

The compiler joins `session_id` to the actor in `model/rso_custom.yaml`, obtains role and tenant from that model, and combines it with `seed/objects_custom.json`, `access_policy_custom.yaml` and operation definitions. Inactive or unresolved sessions are counted as skipped. Duplicate semantic RSO cases are removed deterministically. The compiler enforces `--max-rso`; it fails rather than silently truncating a large suite. It deliberately does not create an unrestricted actor × object Cartesian product: only actions with a resource type and a matching policy rule are considered.

## Build and normalize

From repository root, first prepare a private session file (do not commit it):

```bash
mkdir -p evaluation/private runs/evaluation
cat > evaluation/private/sessions.jsonl <<'JSONL'
{"app":"tenantdesk","session_id":"opaque-session-ref-001","actor_id":"actor-amy","active":true}
JSONL

python lab-apps/custom_1/cyber-range/scripts/build_evaluation_suite.py \
  --sessions evaluation/private/sessions.jsonl \
  --rso-model lab-apps/custom_1/cyber-range/model/rso_custom.yaml \
  --objects lab-apps/custom_1/cyber-range/seed/objects_custom.json \
  --access-policy lab-apps/custom_1/cyber-range/access_policy_custom.yaml \
  --workflows lab-apps/custom_1/cyber-range/workflows/workflows_custom.yaml \
  --state-graph lab-apps/custom_1/cyber-range/business_state_graph_custom.yaml \
  --out-dir evaluation/private/suite

python lab-apps/custom_1/cyber-range/scripts/normalize_ground_truth.py \
  --input lab-apps/custom_1/cyber-range/ground_truth/ground_truth.yaml \
  --output evaluation/private/ground_truth.development.jsonl --split development
```

Compiler outputs:
- `rso.truth.jsonl`: expected allow/deny decisions with session, actor role, tenant, object owner/tenant, operation, relation and policy reason.
- `flow.truth.jsonl`: ordered workflow steps with transition IDs, pre/postconditions, invariants and same-object lineage requirement.
- `suite.manifest.json`: input SHA-256 hashes, output counts, allow/deny/unresolved counts and skipped-session reasons.

YAML files in this repository are JSON-compatible; non-JSON YAML requires PyYAML. The compiler uses only standard-library features for JSON and JSONL session inputs.

## Evaluation and report

```bash
python lab-apps/custom_1/cyber-range/scripts/evaluate_metrics.py \
  --ground-truth evaluation/private/ground_truth.development.jsonl \
  --findings runs/evaluation/findings.normalized.jsonl \
  --events runs/tenantdesk/<run-id>/trace.jsonl \
  --rso-truth evaluation/private/suite/rso.truth.jsonl \
  --rso-predictions runs/evaluation/rso.predictions.jsonl \
  --coverage-report runs/evaluation/coverage_report.json \
  --split development --out runs/evaluation/metrics.json

python lab-apps/custom_1/cyber-range/scripts/render_evaluation_report.py \
  --metrics runs/evaluation/metrics.json \
  --findings runs/evaluation/findings.normalized.jsonl \
  --ground-truth evaluation/private/ground_truth.development.jsonl \
  --rso-truth evaluation/private/suite/rso.truth.jsonl \
  --flow-truth evaluation/private/suite/flow.truth.jsonl \
  --html runs/evaluation/report.html \
  --review-queue runs/evaluation/negative-review.jsonl
```

The HTML report separates confirmed positive matches from negative, unmatched, missed-positive and benign outcomes. The JSONL review queue is append-preserving by stable review ID; a human can add `reviewer`, `reviewed_at`, `decision`, and `notes` fields without losing prior entries. Do not interpret every negative row as a confirmed safe result: it is an evaluation outcome or a review candidate, with its reason and evidence attached.

## Metric priority

1. **Precision and false-positive cost** — primary optimization objective; unmatched and benign findings count as FP.
   Only primary Findings (`finding_class = primary`, `primary_finding_id` null) count toward TP/FP/FN/TN and verdict counts. A secondary Finding (`ineffective_attempt`, `existence_leakage`, `wrong_401`) carries its primary's verdict, so counting it would count one leak twice; secondaries are reported separately by `secondary_class` (Joichiro 2026-12-19, Q-99).
2. **Evidence completeness** — required oracle evidence must be present before treating a finding as confirmed.
3. **RSO decision quality** — false allow/false deny, precision/recall by relation or decision class; unresolved conditional rules are excluded from binary scoring and surfaced for review.
4. **Flow coverage** — ordered step, transition-edge, invariant-probe and same-object lineage coverage. Mere action presence is not complete workflow coverage.
5. **Recall and probe coverage** — report end-to-end FN even when unprobed; report probe coverage separately to expose exploration gaps.

Do not collapse BOLA, RSO and Flow into one weighted score. Report precision, recall, FPR, evidence completeness, RSO allow/deny errors, Flow coverage, triage queue size and requests per true positive independently. HTTP 2xx/5xx alone is not a security oracle; gateway blocks are not target denials. Unknown/conditional outcomes remain unknown.

## Trust boundary and split hygiene

Keep `evaluation/private/` ignored by Git. Never send GT labels, planted flags, split membership, private case IDs, expected-safe status or `vulnerable_if` to the generator, planner, session manager or target. Freeze system/configuration before evaluating held-out data. The existing split is app-correlated (TenantDesk development, ShopFlow held-out), so it measures cross-app transfer rather than stratified unseen-case generalization.


## Redirect handling in RunTrace

`SafetyGateway.send()` keeps automatic redirects disabled by default. Callers may opt in with `follow_redirects=True` and a bounded `max_redirects` (0–10, default 5). Each hop is issued as a separate request to the configured loopback gateway URL, so every hop receives its own gateway decision, request ID and trace event.

The redirect resolver accepts only HTTP(S) locations that resolve to the configured target origin. It rejects cross-origin and scheme changes (including HTTPS downgrade), user-info, fragments, control characters, malformed ports and unsupported schemes. Relative and same-origin absolute locations are resolved to an origin-relative path; the absolute authority is never sent to the proxy client. Redirect loops and excessive hops fail closed. For 303, and POST on 301/302, the next hop becomes GET and drops the request body/content headers; 307/308 preserve method and body. Approval is deliberately not carried to the next hop. The gateway must independently authorize the redirected operation. Same-origin credentials remain available to the request, but no credentials are sent to another origin because cross-origin redirects are rejected.

The custom_1 `run_trace.py` helper and the lower-level client continue to return 3xx responses without following them unless an equivalent explicit opt-in is added there. Never follow an absolute `Location` directly with generic `urlopen()`.

Tests cover: default no-follow behavior, an allowed same-origin redirect producing a second gateway request, cross-origin/user-info/scheme-change rejection, loop detection, approval reset, and POST-to-GET behavior for 303. The reverse-proxy integration test also verifies that a 302 does not cause a hidden follow-up request. A 3xx is not itself evidence of bypass; bypass occurs only if the client follows outside the gateway enforcement boundary.
