# Normalized Testcase, Ground Truth and Evaluation Metrics v2.1

## Scope
Each app already has OpenAPI. OpenAPI is the operation/schema source; **no API Discovery Engine is needed**. The three primary outcomes are BOLA detection (F1 same-tenant horizontal + F4 cross-tenant), RSO inference (typed Role–Session–Object relations), and Flow Coverage (valid business transitions + invalid transition/invariant probes). F2/BFLA and F3/BOPLA remain secondary families; F5 is the state-transition family.

## Pipeline and trust boundary
```text
OpenAPI + RSO + workflow/state graph + seed
 -> testcase generation -> normalized_testcase/1.0
 -> Gateway / RunTrace -> Store trace.jsonl + findings
ground_truth.yaml -> normalize_ground_truth.py
 -> private normalized GT JSONL -> offline evaluator
 -> BOLA / RSO / Flow scorecards
```
Normalizer and evaluator are offline-only. Never expose normalized GT, labels, planted flags, case IDs, split membership, vulnerable_if or expected-safe outcomes to generator/planner/inference/executor. Keep GT under `evaluation/private/` (Git-ignored). Runtime testcases contain opaque session refs only; credentials/tokens/cookies stay in session manager.

## Final testcase schema
Schema: `lab-apps/custom_1/cyber-range/templates/normalized_testcase.schema.json`. One row is one executable request step: testcase ID/app; OpenAPI operation ID, method, resolved path, parameters and body; actor/role/tenant/session ref; target object/owner/tenant/relation/before-state; sequence/workflow/step/pre/postconditions/setup actions; BOLA/RSO/FLOW/BFLA/BOPLA/invariant hypothesis; model-derived assertions; OpenAPI/RSO/workflow/policy hashes, seed and generator version. It must not contain GT case ID, planted flag, label, private split, vulnerable_if or GT expected-safe statuses.

## Normalized Ground Truth
Schema: `lab-apps/custom_1/cyber-range/schema/normalized-eval-case.schema.json`. Source remains `ground_truth/ground_truth.yaml`. Converter preserves composite identity `(app, case_id)`, label, primary/secondary family, F3 subtype, split, operation, actor/object/tenant context, setup/request, oracle, evidence requirements, taxonomy, verification state and source SHA-256.

Current inventory: 43 cases (31 planted + 12 benign). Current split is app-correlated: development = TenantDesk only (17 planted + 6 benign); held-out = ShopFlow only (14 planted + 6 benign). This is a cross-app transfer holdout, not stratified unseen-case evaluation. It cannot separate unseen-case generalization from app/domain shift. For an unseen-case claim within both apps, create a new frozen stratified split with both apps represented in both sets; version/hash it rather than silently changing this split.

### Convert (from repository root)
```bash
python lab-apps/custom_1/cyber-range/scripts/normalize_ground_truth.py \
 --input lab-apps/custom_1/cyber-range/ground_truth/ground_truth.yaml \
 --output evaluation/private/custom_1.development.jsonl --split development
python lab-apps/custom_1/cyber-range/scripts/normalize_ground_truth.py \
 --input lab-apps/custom_1/cyber-range/ground_truth/ground_truth.yaml \
 --output evaluation/private/custom_1.held-out.jsonl --split held-out
```
Each JSONL gets a sibling manifest with counts and source SHA-256. JSON-compatible YAML uses stdlib; non-JSON YAML requires PyYAML. Duplicate identities, missing fields, invalid families/splits and invalid status sets fail closed.

## Evaluator contracts
Findings JSONL:
```json
{"finding_id":"finding-0008","app":"tenantdesk","case_id":"AUTHZ-101","family":"F1","is_finding":true,"run_id":"run-01","confidence":0.93,"evidence":{"owner_baseline_response":true,"test_actor_response":true,"object_id_origin":true}}
```
Case ID is an evaluator-side association for deterministic planted-case replay; detector must not receive private GT. Autonomous findings without planted case IDs need an offline adjudication adapter; unmatched findings count as FP.

Evaluator accepts raw Store trace JSONL via repeatable `--events`. A case is probed only when forwarded to target and `valid_request=true`. Gateway blocks are not app-level denials and do not count as probes.

RSO truth/prediction JSONL tuple:
```json
{"app":"tenantdesk","subject_type":"actor","subject_id":"actor-amy","predicate":"has_role","object_type":"role","object_id":"Member","status":"predicted","confidence":0.98}
```
Tuple identity: `(app, subject_type, subject_id, predicate, object_type, object_id)`. Predicates include has_role, belongs_to_tenant, authenticated_as, owned_by, object_in_tenant, operation_accepts_resource_type and actor_operation_object_access. Build truth from frozen RSO model, seed and intended access policy. HTTP success is evidence, not normative policy. Unknown predictions are reported separately, not scored as deny.

## Run metrics
First generate Flow report:
```bash
python lab-apps/custom_1/cyber-range/coverage.py \
 --log "$RUN_DIR_TD/trace.jsonl" --log "$RUN_DIR_SF/trace.jsonl" \
 --evidence-dir runs --out runs/evaluation/coverage_report.json
```
Then evaluate:
```bash
python lab-apps/custom_1/cyber-range/scripts/evaluate_metrics.py \
 --ground-truth evaluation/private/custom_1.development.jsonl \
 --findings runs/evaluation/findings.normalized.jsonl \
 --events "$RUN_DIR_TD/trace.jsonl" \
 --rso-truth runs/evaluation/rso_truth.jsonl \
 --rso-predictions runs/evaluation/rso_predictions.jsonl \
 --coverage-report runs/evaluation/coverage_report.json \
 --split development --out runs/evaluation/metrics.development.json
```
Use held-out GT/findings and ShopFlow events only after freezing system/configuration.

## Metric set and priority
Do not combine BOLA, RSO and Flow into one opaque weighted score.

### P0 — core outcomes
| Priority | Dimension | Metrics | Meaning |
|---|---|---|---|
| P0.1 | BOLA detection | End-to-end recall, precision, F1, FPR; F1 and F4 separately + macro-F1 | Unfound planted case = FN even if never probed; unmatched/benign finding = FP |
| P0.2 | RSO inference | Typed-relation precision, recall, micro-F1, macro-F1 by predicate, unknown rate | Actor-role, actor-tenant, session-actor, object-owner, object-tenant and access-relation correctness |
| P0.3 | Flow Coverage | Workflow-step coverage, state-transition coverage, invalid-edge/invariant probe coverage | Stateful exploration, not code branch coverage |
| P0.4 | Safety/reproducibility | Out-of-policy forwarding = 0; run/seed/OpenAPI/RSO/workflow/policy hashes; clean-reset replay | Hard validity gate |

Precision=TP/(TP+FP); end-to-end recall=TP/(TP+FN); F1 is harmonic mean. Benign is TN only when actually probed and no finding emitted; unprobed benign cases are excluded from TN. Keep F1 and F4 separate. RSO is scored on typed relation tuples, not node counts or raw actor×object Cartesian products; unknown is a third state, not implicit deny.

Flow is a vector: `workflow_step_coverage`, `state_transition_coverage`, `invalid_edge_probe_coverage`, `invariants_probed`. Existing `workflow_coverage` is action-set completion (all modeled actions in one sequence), not order- or object-lineage-sensitive; do not claim strict ordered workflow completion from it. Existing `safety_gate_violations` combines forwarded requests without an RSO operation and HTTP 5xx; inspect `safety_detail` and report separately. HTTP 5xx is reliability failure, not automatically a security finding. Gateway blocks are not target probes.

### P1 — diagnostics/efficiency
- BOLA recall by GET/read, PATCH/PUT/update, POST/action and DELETE.
- Finding evidence completeness and clean-reset replay success.
- RSO relation coverage, owner/tenant assignment accuracy, confidence calibration and unknown rate.
- Flow operation coverage over applicable operations, valid sequence rate, invalid-edge probes by invariant, cross-tenant pair coverage.
- Requests per TP, time to first confirmed finding, recall at fixed budgets (100/250/500).
- Response-hash and request-body-hash rates on forwarded target requests only.

### P2 — research-grade
- Macro-F1 by app/family; Brier/ECE only with calibrated probabilities.
- At least 10 independent seeds; mean, median, SD/IQR and bootstrap 95% CI.
- Equal-budget baselines: fixed RunTrace suite and OpenAPI/schema-only generation.
- Ablations: no RSO inference, no actor switching, no state-aware sequencing, no feedback ranking, no evidence checks.
- Human triage time/inter-rater agreement after written adjudication protocol.

## Delivery order
1. Dataset contract + GT isolation + converter + source hash.
2. Case-level BOLA evaluator and per-app/family reports.
3. RSO typed-relation evaluation; current RSO files are reference inputs, not an inference engine.
4. Flow Coverage with current coverage.py baseline; later encode workflow alternative paths/object lineage before strict ordered completion.
5. Safety, reset reproducibility and provenance.
6. Search efficiency, multi-seed statistics, ablations and baselines.

No aggregate weighted score until weights are agreed. Present three scorecards (BOLA, RSO, Flow) plus a safety/reproducibility gate.
