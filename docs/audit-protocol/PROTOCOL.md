# Operational Audit Protocol

**Protocol version:** `0.2.0-validation-revision-draft`  
**Audit object:** end-to-end correctness of the project pipeline, its stage handoffs, and resulting audit work and reports
**Status:** Operational procedure assembled; target profiles and effectiveness claims remain gated by [`RELEASE_CRITERIA.md`](RELEASE_CRITERIA.md).

Use this document to conduct one bounded audit. Check every registered pipeline stage and handoff, from authorization and source inputs through evidence, findings, evaluation and final report. Include optional and unimplemented stages; distinguish static inspection from executed evidence. An unimplemented or unexecuted required stage is `NOT ASSESSED` and blocks an end-to-end pass. This revision incorporates the verified findings in [`VALIDATION_REPORT.md`](VALIDATION_REPORT.md). It does not repair or validate every checker limitation. Package status remains draft.

## 0. Normative module map and decision vocabulary

Read this core together with the applicable modules below. A profile is a candidate input, not an approved template.

| Module | Purpose | Required status |
|---|---|---|
| [`TEMPLATE_AUTHORING.md`](TEMPLATE_AUTHORING.md) and one reviewed profile | Frozen scope, obligation universe, oracle, evidence and applicability | Owner and independent reviewer approve before execution |
| [`BUILD.md`](BUILD.md) | Common controls, report record and claim trace | Apply to every audit |
| [`METRICS.md`](METRICS.md) | Metric definitions and denominators | Apply only when the report makes metric claims |
| [`TEST_SUITE.md`](TEST_SUITE.md) | Protocol disposition cases | Record each case outcome and evidence |
| [`VALIDATE.md`](VALIDATE.md) | Earlier desk-check history | Historical result only; see current validation report |
| [`VALIDATION_REPORT.md`](VALIDATION_REPORT.md) | Finding decisions and current executed/proposed test ledger | Governs claims about this validation |
| [`RELEASE_CRITERIA.md`](RELEASE_CRITERIA.md) | Package, template and report release gates | Non-compensating gates |

Normative statuses are `PASS`, `FAIL`, `NOT ASSESSED`, and `N/A`. `N/A` requires a reason approved in the template before execution. `NOT ASSESSED` never counts as a pass. Finding dispositions (`confirmed`, `safe`, `needs-review`, `unsupported`, `not-assessable`) are separate from control statuses. Criterion scores are descriptive only and cannot override a critical control.

Decision precedence: (1) a confirmed safety breach, contamination, evidence substitution, or materially false claim is `FAIL`; (2) absent authority, corrupted/malformed evidence, or missing critical evidence is `NOT ASSESSABLE` for the affected claim and blocks release; (3) a critical control rated `FAIL`, partial, or `NOT ASSESSED` prevents an unqualified pass; (4) `CONDITIONAL PASS` is allowed only for an explicitly narrower claim when all gates supporting that claim pass and no safety breach exists; otherwise `FAIL` or `NOT ASSESSED` applies. A pass requires human decision-owner approval.

## 1. Roles

Assign these roles before the audit. One person may hold more than one role except that the independent reviewer cannot independently review their own work.

| Role | Responsibility |
|---|---|
| Audit owner | Approves scope, template, deviations and final decision; accepts residual risk. |
| Auditor | Collects evidence, applies the protocol/template and prepares findings/report. |
| Independent reviewer | Challenges source authority, evidence, verdicts, calculations and limitations. |
| Target custodian | Confirms authorization, target build/state, test accounts and stop contact. |
| Ground-truth custodian/evaluator | Keeps labels outside the generator/runtime; performs the frozen join and retains evaluator artifacts. |

## 2. Choose and approve the target template

Select each target separately. Current profile modules are `custom`, crAPI, ShopFlow and TenantDesk under [`profiles/`](profiles/). Profile presence does not mean the template is approved.

Before collecting audit evidence, complete the manifest in [`TEMPLATE_AUTHORING.md`](TEMPLATE_AUTHORING.md). The audit owner and independent reviewer must approve:

- target/domain, written authorization, origin, allowed operations and stop conditions;
- target build, source artifacts, seed/start-state method and applicable families;
- template-specific criteria, expected outcomes, required evidence and exclusions;
- ground-truth custody/split, if evaluation metrics are used;
- metric formulas, denominators, sample plan and thresholds (thresholds before results);
- reviewer roles and evidence retention location.

If policy/model sources conflict, block the affected test cells until a human resolves the conflict. Independent cells may proceed only when the approved template says they are unaffected. Missing rules remain unknown.

## 3. Freeze the audit record

Create a unique `audit_id` and capture these fields before execution:

```yaml
audit_id: <unique-id>
protocol_version: 0.2.0-validation-revision-draft
template_id: <approved-template-id>
template_version: <version>
target_id: <one-target>
target_build: <immutable-build-or-image-id>
authorization_ref: <document-and-locator>
auditor: <name>
independent_reviewer: <name>
decision_owner: <name>
started_at: <UTC timestamp>
initial_state_id: <seed-or-state-fingerprint>
source_hashes: <spec-policy-model-config-test-suite hashes>
ground_truth_custodian: <name-or-none>
metric_definitions_version: <version/hash>
sampling_plan: <frozen plan>
stop_conditions: <approved list>
```

### 3.1 Evidence custody and integrity

Treat manifests, traces, policy files, templates, labels and reports as untrusted until verified. Record SHA-256 digests for every source and artifact in a frozen manifest whose trust anchor is independent of the run directory. Hashes copied between an artifact and its manifest are not independent verification. Recompute digests at intake and report generation; record custodian, timestamp source, access/transfer log, event sequence/count reconciliation and retention location. Reject duplicate artifact identities, unsafe paths and symlinks unless explicitly resolved and recorded. If trusted expected digests or custody cannot be established, integrity is `NOT ASSESSED`, never `PASS`.

Keep separate audits for different targets/builds/templates. A changed source, policy, model, template, seed or target build creates a new audit run/version; do not describe it as an identical replay.

## 4. Common critical controls

Complete these controls for every audit, recording `PASS`, `FAIL`, `NOT ASSESSED`, or `N/A` with evidence and reviewer:

| Control | Auditor action | Required record |
|---|---|---|
| Authorization | Compare gateway target/method/path configuration with written authorization and template plan. | Authorization reference, reviewed configuration hash, approver. |
| Safety boundary | Confirm probes use the authorized path and blocked/dry-run/forwarded events are distinct. | Gateway/run evidence; count of forwarded out-of-scope requests (must be zero). |
| Data handling | Check redaction, credential exclusion and ground-truth separation. | Artifact scan/review and any incident record. |
| Provenance | Trace each material claim to finding/metric, evidence/event, run and frozen source/template. | Claim-to-evidence index and integrity hashes. |
| Uncertainty | Confirm unknown rules/evidence are marked unknown, needs-review or not assessable. | Counts and reasons; no silent conversion to safe/deny/pass. |
| Human accountability | Obtain named reviewer adjudication and decision-owner sign-off. | Review log, decision and date. |
| Reporting | Include scope, denominator, methods, deviations, limits and per-target results. | Final report and artifact index. |

### Stop work immediately if

- an unapproved target or operation is contacted;
- an out-of-scope request is forwarded;
- held-out ground truth becomes available to the generator/runtime;
- a credential or secret is exposed in an artifact;
- evidence capture fails so the action cannot be reconstructed;
- target behavior creates risk outside the authorized lab boundary.

Preserve evidence, stop affected runs and notify the decision owner. Resume only after documented human approval and a new/updated scope record. Invalidate affected metrics after ground-truth leakage or untracked semantic changes.

## 5. Execute template-specific checks

Follow the approved template in a target-isolated run. For each planned case, record:

```text
case_id, target_id, template_version, family/check_id,
applicability, actor/context, object/resource, operation/state,
expected rule and its source, action/run/evidence IDs,
gateway outcome, observed outcome/effect, evidence level,
verdict, uncertainty/review reason, reviewer disposition
```

Use the project taxonomy for F1–F5 only when the selected template supports that family. Preserve its classification precedence, evidence requirements and unknown handling. A gateway block is not an application denial. A status code alone never proves a violation. For writes, require the template's readback/effect evidence; weak or missing evidence remains needs-review.

Record every applicable case as exercised, skipped, blocked, invalid, incomplete or unsupported. Do not drop cases from the denominator silently. Record a reason for each exclusion or skip.

Before execution, the approved template must enumerate the obligation universe for each supported family: actor/role, tenant/ownership relation, object/property, operation, relevant state/transition, negative/boundary case and, where applicable, repeated/concurrent/timing-sensitive behavior. The independent reviewer challenges omitted combinations and exclusions. Coverage against a self-declared short list alone cannot support a complete-coverage claim. Unknown, conditional, contradictory or absent rules remain unresolved until an authoritative source resolves them.

### 5.1 Registered pipeline stages and handoffs

Before execution, freeze the complete stage list from `src/pipeline/stages.py`, including optional stages and stages whose implementation is missing. For every registered stage, record its implementation, prerequisites, input/output artifacts, state changes, error/stop behavior, downstream consumer, and evidence level. Mark each stage `executed`, `skipped` with reason, `failed`, `stopped`, or `unimplemented`; do not treat a successful export of an aborted run as a completed pipeline. Assess both enabled and disabled/skip paths for optional stages, even if a particular run uses only one. Trace key identifiers, hashes/versions, and contract fields across each handoff. Report static inspection, unit tests, integration tests, and a full run separately. The end-to-end claim is `NOT ASSESSED` if any in-scope stage path or handoff lacks execution evidence.

## 6. Audit findings and evidence

For each material finding/report claim:

1. Verify the expectation source is authoritative and reviewed for the stated purpose.
2. Verify the actor, target, operation, object/state and case identity match the linked events.
3. Check common and family-specific evidence against the approved template contract.
4. Recompute the verdict under the documented oracle; record disagreements without modifying source outputs.
5. Confirm status/effect handling, evidence level, hashes, redaction and timestamp/version linkage.
6. Assign an independent reviewer to every high-impact finding and to the frozen risk-based sample.
7. Record the final adjudication as confirmed, safe, needs-review, unsupported or not assessable, with rationale.

Structural evidence completeness and semantic evidence validity are separate measurements. A complete record with a wrong actor, event, model or source is not substantiated evidence.

Redaction scanning is a detector, not proof of redaction. Review a defined redaction schema across headers, URL/query/userinfo, bodies, nested fields and attachments; test known synthetic canaries and alternate encodings. A clean heuristic scan must be worded as “no configured detector matched,” never “no secrets present.” Any possible real credential exposure triggers stop-work and incident handling.

## 7. Audit the evaluation

Use this section when the report makes detection/effectiveness claims against ground truth. If no suitable ground truth exists, mark ground-truth metrics N/A with rationale; do not manufacture TP/FP/FN/TN.

1. Verify labels and split membership were evaluator-only and were not exposed to planning, generation or runtime.
2. Freeze the evaluator version, label source/hash, split, matching rules, exclusions and case-join key.
3. Independently reconstruct the finding-to-label joins; inspect unmatched and ambiguous joins.
4. Recompute TP, FP, FN and TN and all derived metrics from frozen inputs. Record evaluator output and independent calculation separately.
5. Compare reported counts/rates; document rounding tolerance and every discrepancy. Block affected metric claims until explained and corrected.
6. Report results separately by target, template/family, evidence level, expectation strength and split where data supports the cut.
7. Count known unprobed positives as end-to-end misses; report conditional recall separately.
8. Audit benign cases and false positives; do not interpret absence of a finding as proof of safety.
9. State sample size, denominator, exclusions, ground-truth limits and uncertainty. Do not pool targets as the sole release basis.
10. Define a case/opportunity unit, label provenance and confidence, duplicate/alias resolution, unknown/open-world treatment, and truth-set update/version procedure. An absent label is not a benign label. Recompute after newly discovered positives and preserve prior versions; post-result changes invalidate the affected effectiveness claim unless independently adjudicated and disclosed.

Counts-only arithmetic is a consistency check, not evaluation validation. `PASS` for metric arithmetic must not be described as validated labels, joins, denominators or effectiveness. Reconstruct case-level joins from frozen findings and evaluator-only labels; reconcile duplicate, unmatched and ambiguous joins. Validate counts as nonnegative integers excluding booleans and reconcile totals to the frozen opportunity universe.

The full metric registry and formulas are in [`METRICS.md`](METRICS.md). Numeric thresholds and minimum sample sizes must be approved before outcomes are observed. Without approved thresholds, report performance descriptively and do not issue an effectiveness pass.

## 8. Replay and reproducibility

Replay only when the target build and initial state are equivalent, demonstrated by a state fingerprint or approved fresh-object isolation. Compare ordered case IDs, gateway outcomes, verdicts and observed effects after only declared volatile-value normalization. Preserve original and replay manifests.

If build/state equivalence cannot be demonstrated, mark replay not assessable. Explain environmental drift and do not count it as a successful or failed equivalent replay.

## 8.1 Input/schema and empty-run handling

Validate all JSON shapes and required fields before semantic checks. Reject booleans where numeric counts are required. Empty traces are `NOT ASSESSED` unless an approved zero-traffic run explicitly reconciles its planned cases and run status; they cannot pass checks vacuously when execution is claimed. Missing redacted request/response fields, inconsistent case counts, malformed metadata and undeclared artifacts block affected claims. The checker must return a controlled machine-readable error/disposition, not a traceback.

## 8.2 Scope interpretation

The written authorization and approved template are the scope authority; a generated allowlist is only a derived artifact. Independently compare scheme, host, port, method, path, redirects and any query-sensitive operation with the approved authorization. Define URL/path decoding and canonicalization to match the actual gateway/router. Reject broad wildcards and ambiguous/encoded path forms unless explicitly authorized and tested. A gateway block is not application behavior.

## 9. Score and decide

Rate each applicable criterion per target/template:

- `2` meets with evidence;
- `1` partially meets, with a stated gap;
- `0` does not meet or required evidence is absent;
- `N/A` does not apply, with reviewer rationale;
- `NE` not evaluated, which cannot support a pass.

Do not sum/average ratings. Report metrics separately. Apply these outcomes:

- **Process-conformance pass:** approved template; all applicable common critical and template gates meet; no unresolved critical issue; exclusions/unknowns do not undermine the stated claim; human sign-off recorded.
- **Effectiveness pass:** process-conformance pass plus appropriate uncontaminated ground truth, pre-agreed thresholds/sample size, independently checked evaluation, and required results meeting those thresholds.
- **Conditional/limited:** no critical safety failure, but a material applicable criterion is partial/not evaluated; state exactly which narrower claim remains supported and the closure evidence.
- **Fail:** critical gate failure, unsafe boundary crossing, contaminated evaluation, material unsupported claim or misrepresented result.
- **Not assessable:** authority, template, ground truth or evidence is insufficient for the decision.

An effectiveness pass is currently unavailable until the release gates are met. A process-conformance conclusion may be made only for a separately approved template and only for the scope actually audited.

## 10. Report and retain

Use the report form in [`BUILD.md`](BUILD.md) and include:

- exact claim and decision, protocol/template versions, target and authorization;
- frozen inputs, hashes, run IDs, start-state evidence and deviations;
- per-template coverage counts and criteria ratings;
- finding adjudications and evidence links;
- evaluator/matching versions, raw confusion-matrix counts, denominators, recomputed metric values and discrepancies;
- metric limitations, uncertainty, unsupported cases and remediation owners;
- auditor, independent reviewer and decision-owner sign-off.

Retain the evidence packet under approved access controls. Do not export raw credentials, tokens, cookies, secrets or evaluator-only labels. Version every semantic change and rerun affected checks before relying on updated results.

### Run the offline checker

After collecting a run directory, use the repository checker to inspect manifest/artifact integrity, trace consistency, redaction indicators, generated allowlist matching and optional metric arithmetic:

```bash
python3 scripts/audit_protocol.py runs/<target>/<run_id> --target <target>
```

Add `--metrics <metrics.json>` to check published metric arithmetic/scope fields. Add `--output <report.json>` to save the machine-readable report and `--fail-on-incomplete` when an automated job should fail unless every applicable check is assessable. The checker is offline; it cannot establish written authorization, ground-truth custody, semantic policy correctness or human sign-off. Its `INCOMPLETE` result requires those manual checks.

## 11. Required supporting modules

- Core design and reporting form: [`BUILD.md`](BUILD.md)
- Executable artifact checks: [`../../scripts/audit_protocol.py`](../../scripts/audit_protocol.py)
- Challenge findings: [`CHALLENGE.md`](CHALLENGE.md)
- Protocol conformance cases: [`TEST_SUITE.md`](TEST_SUITE.md)
- Metrics and evaluation integrity: [`METRICS.md`](METRICS.md)
- Target modules: [`profiles/`](profiles/)
- Known limitations: [`LIMITATIONS.md`](LIMITATIONS.md)
- Release gates: [`RELEASE_CRITERIA.md`](RELEASE_CRITERIA.md)
