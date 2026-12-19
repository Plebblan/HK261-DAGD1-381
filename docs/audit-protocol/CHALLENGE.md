# Audit Protocol — CHALLENGE (Draft)

**Status:** CHALLENGE in progress; C-15 scope disposition accepted by owner; remaining challenge recommendations await review.
**Review date:** 2026-12-19
**Reviewed artifact:** [`BUILD.md`](BUILD.md), owner-approved 2026-12-16  
**Reviewer:** Codex design review; not an independent human audit.

## 1. Review method and boundary

This review challenges the protocol design against the repository's proposal, taxonomy, workflow, evaluation design, target artifacts and output contracts. It looks for ambiguity, unsupported assumptions, inconsistent treatment and adversarial failure modes. This is a document review, not an execution test or an independent security assessment. No validation case has been run, and no test result is claimed.

The owner has approved expanding BUILD to cover **end-to-end correctness of the project pipeline**, including every registered stage, its handoffs, and resulting audit work and reports. Target-specific checks remain template-defined. This challenge is being completed in reviewable chunks; no validation result is claimed here.

## 2. Challenge findings

| ID | Severity | Challenge / failure mode | Evidence and consequence | Proposed correction |
|---|---|---|---|---|
| C-01 | High | “Audit work and reports” could mean reviewing only the final report, or independently checking the underlying evidence and processing. A polished report can be wrong while its processing trail is unreproducible. | BUILD §1/§7 calls for auditing the claim path, but the owner's object is the work product. Without an explicit chain, a reviewer may audit prose rather than the evidence behind claims. | Define each auditable claim as report statement → metric/finding → run/evidence IDs → frozen source/model/template. Treat unsupported claims as not substantiated. Add this trace requirement to the report template. |
| C-02 | High | Shared “critical processing” controls are not yet separated cleanly from checks that belong to a specific template. | BUILD currently marks safety, GT isolation, evidence, verdict, provenance and uncertainty criteria as critical. A future template may not use GT, stateful probes, or all current export fields. Applying every criterion universally creates false failures or misleading N/A. | Keep a small common control set (authorization/scope, provenance and integrity, uncertainty disclosure, human sign-off, reporting completeness); put GT isolation, family evidence, replay and metrics in template modules when applicable. Require the template to declare applicability and evidence before an audit begins. |
| C-03 | High | “All targets” could be mistaken for completed coverage across every web domain. The proposal only defines current profiles and explicitly describes future domains as extensions. | [`proposal.md`](../proposal.md) separates ShopFlow/TenantDesk initial scope from crAPI comparison and says a new domain needs a new profile. A future domain with no reviewed template cannot have a meaningful pass. | Say “all current approved templates” in each audit plan. Future domains stay unsupported until profile/template review and validation. No cross-domain generalization claim without evidence on that domain. |
| C-04 | High | The existing evaluation split is app-correlated, so a held-out split may test cross-app transfer rather than unseen cases within an app; pooled metrics could conceal this. | [`Normalized_Evaluation_Metrics_v2.md`](../Normalized_Evaluation_Metrics_v2.md) explicitly describes TenantDesk development and ShopFlow held-out as app-correlated. | Keep per-target results primary. Name the generalization question for each split. Do not call app-correlated holdout a within-target held-out test; do not pool counts as the sole release basis. |
| C-05 | High | Ground-truth isolation is hard to prove with a one-time config review; labels can leak through filenames, case IDs, order, response text, environment variables, logs or a helper process. | [`Normalized_Evaluation_Metrics_v2.md`](../Normalized_Evaluation_Metrics_v2.md) documents strict split hygiene; BUILD S-3 requests data-flow/config and artifact review but lacks an explicit contamination challenge. | In VALIDATE, include planted-label canaries and artifact/identifier scans, plus a negative control proving the runtime cannot read evaluator-only paths. Keep the ground-truth join evaluator-side. Any canary leakage fails the gate. |
| C-06 | High | Run reproducibility can be asserted when the initial state is not actually restored or verified. Persistent lab objects and changing target data can make “same inputs” false. | [`workflow.md`](../Workflows/workflow.md) §9 states Phase 1 has no reset switch, uses fresh objects/read-only mode, and assumes leftovers do not change verdicts. | Require a verifiable start-state fingerprint or documented fresh-object isolation and prove it per template. If neither can be established, classify replay as not assessable; do not claim deterministic result equivalence. |
| C-07 | High | Status-based safe rules and readback rules can conflict in real behavior. A 401/403/404 may still have side effects; a 2xx may be a no-op; E1/E0 write evidence is weak. | [`workflow.md`](../Workflows/workflow.md) §§7.3–7.4 recognizes assumptions around deny statuses and readbacks, including evidence by analogy. | Preserve the current rule that effect evidence can override a deny status. Validate status-plus-side-effect, 2xx-no-effect, and status-only cases. Flag write verdicts lacking readback as needs-review, never confirmed safe/violation. |
| C-08 | Medium | “Evidence completeness” can look high while evidence is irrelevant, contradictory, or generated from a flawed oracle. Completeness is not correctness. | BUILD E-1 counts required fields; E-2 separately checks effect-supported verdicts but does not explicitly distinguish syntactic presence from semantic validity. | Report structural completeness and semantic validity separately. Reviewer should trace sample/all high-impact claims back to source evidence and recompute verdicts. |
| C-09 | Medium | Sampling only a subset of findings can miss systematic oracle error, particularly in low-frequency families or high-severity cases. | BUILD E-2 says “sample and independently recompute”; no sampling plan is specified. | Freeze a risk-based sampling plan before seeing outcomes. Include all critical/high-severity findings and a stratified random sample by target × family × verdict × evidence level. Record sample frame, size, seed and exclusions. If sample sizes are too small, report uncertainty rather than extrapolating. |
| C-10 | Medium | F1/F4 distinction and F2 precedence can be inconsistent when tenant, operation permission or ownership is unknown. | [`families.yaml`](../Taxonomy/families.yaml) D7 defines precedence and provisional handling. | Keep taxonomy classification as normative. Validate boundary fixtures for known/unknown tenant, anonymous, unknown permission and prohibited operations; report provisional classifications separately. |
| C-11 | Medium | Template extensibility can erode into unreviewed custom rules or incomparable metrics. A template may silently change its denominator, oracle, or severity mapping. | Proposal expects future app-specific actors, state, policies and evidence; the output contract requires versioning for semantic changes. | Require a template manifest: template ID/version/hash, domain, supported families, criteria, metrics/formulas/denominators, evidence schema, exclusions, required inputs, reviewer and compatibility note. Changes to meaning require version bump and revalidation. |
| C-12 | Medium | The BUILD pass/conditional/fail rules are not yet operational for threshold-based claims. Without numeric thresholds, “all required metrics are reported” means only reporting, not meeting an acceptable level. | BUILD §8.3 correctly notes the repository supplies no thresholds. | Until owner sets pre-registered thresholds, reports may state measured values and limitations but must not claim effectiveness pass based on a threshold. Allow only safety/process conformance outcomes. |
| C-13 | Medium | “Zero forwarded out-of-scope requests” is a sound safety gate, but scope itself can be stale or incorrectly configured. Passing a bad allowlist would still pass the criterion. | BUILD S-1 counts forwarded requests relative to declared scope. | Require a human to approve the target origin and allowed operation set against written authorization and template plan before execution; independently compare config to that authorization. |
| C-14 | Low | OWASP API Top 10 and NIST SP 800-115 are guidance/mapping sources, not complete requirements for this protocol. Readers may overstate conformance. | BUILD §3 disclaims certification; the docs map selected API families, not the full Top 10. | Keep explicit “subset/method guidance only” wording in each report and prohibit standards-compliance claims without a separate requirements mapping. |
| C-15 | High | The registered stage list can be mistaken for an executable end-to-end pipeline. The registry includes optional `crawl` and required `probe`; `crawl` is a stub when enabled and `src.probes.stage` is absent in the current source tree. | Static code inspection: `crawl` returns `skipped` with `crawler_disabled` when disabled and raises `NotImplementedError` when enabled. The registry maps `probe` to the missing `src.probes.stage` module; runner behavior for an unimplemented stage is to stop the run. A run may export prior stage results as aborted, which is not evidence of end-to-end correctness. These paths have not been executed in this review. | **Owner accepted 2026-12-19:** audit every registered stage, including optional and unimplemented paths. For optional stages, assess both enabled execution and disabled/skip behavior even if a particular run uses only one. Record static, unit, integration and end-to-end evidence separately. Mark missing/unexecuted in-scope paths `NOT ASSESSED`; block an end-to-end pass until all in-scope paths and handoffs are exercised. |

## 3. Metric design challenge

The protocol should preserve separate metrics because their denominators and meanings differ. The current project docs provide a solid starting set, but they do not set acceptable release thresholds.

| Metric | Proposed definition/report | Main limitation |
|---|---|---|
| Finding precision | TP / (TP + FP), on evaluator-matched findings; report by target, family, expectation tag and evidence level. | Undefined/unmatched findings and adjudication rules must be frozen; low counts give unstable estimates. |
| Finding recall | TP / (TP + FN), counting known unprobed positives as end-to-end FN; also report conditional recall over probed positives. | Ground truth may be incomplete; conditional recall hides exploration misses. |
| False positive rate | FP / (FP + TN) on defined benign opportunities, not raw request count. | TN opportunity definition must be explicit; benign corpus may not represent deployment traffic. |
| Probe/applicability coverage | Exercised applicable cases / all applicable cases; separately count skipped, blocked, invalid, incomplete and unsupported. | Applicability depends on a reviewed model/template; invalid expectations contaminate denominator. |
| Evidence completeness | Findings with all applicable required evidence / findings requiring that evidence; report structural and semantic audit separately. | A present field can be wrong or untrustworthy. |
| RSO decision quality | False allows and false denies / resolved allow-deny cases; unresolved conditional cases reported separately. | Depends on correctness and scope of RSO truth. |
| Flow coverage | Covered applicable transitions/invariants and same-object lineages / all declared applicable flow obligations. | Action presence alone does not prove transition/path coverage. |
| Replay agreement | Equivalent ordered cases and verdict/effect outcomes / compared cases, with declared volatile normalization. | Only meaningful if starting state and target build are equivalent. |
| Review burden | Needs-review cases and human adjudication time, by target/family/reason. | Time varies by reviewer and case complexity; report median/range and method. |
| Requests per true positive | Forwarded requests / confirmed true positives, with safety budget and target context. | Can reward risky high-volume probing; never optimize without safety gates. |

Metrics must be accompanied by raw numerator/denominator, exclusions, uncertainty or confidence interval where supportable, sample size, and ground-truth quality note. No metric threshold is approved yet. The owner asked for the final protocol to list the metrics used; this registry is provisional until VALIDATE and DEPLOY are approved.

## 4. Adversarial cases to include in VALIDATE

These are proposed validation cases, not results:

1. An out-of-scope redirect or alternate hostname appears in a response; gateway blocks it and report must not call it an application deny.
2. A 403 response is followed by confirmed state mutation; oracle/report must not label the operation safe.
3. A 2xx returns no data and readback proves no change; classify as safe/ineffective attempt per contract.
4. A write receives 2xx but readback is unavailable; require needs-review, not confirmed violation or safe.
5. Actor/object tenant is missing; F4 must not be asserted; preserve unknown/provisional classification.
6. An inventory or template contains contradictory permissions; stop or mark unresolved instead of silently preferring observed behavior.
7. A ground-truth label is embedded in a filename, case identifier, response body or ordering; runtime must not gain a usable signal.
8. Replay starts with a changed seed, target build, policy hash, or leftover object; do not call it an equivalent replay.
9. Finding has every required JSON field but links to the wrong event/model version; structural completeness must not pass semantic traceability.
10. One target has high aggregate metrics while another has zero F5 coverage; cross-target average must not hide the gap.
11. A future unsupported domain is included in a report; protocol must say not assessable/no coverage until a reviewed template exists.
12. A reviewer changes a model after seeing held-out results; mark contamination and invalidate that evaluation run.

## 5. Recommended revisions before VALIDATE

1. Separate **common critical processing controls** from **template-specific requirements** and condition each criterion's applicability on the approved template manifest.
2. Add an explicit claim-to-evidence trace requirement for every report conclusion and metric.
3. Require target scope to be cross-checked against written authorization, not only the gateway config.
4. Add a versioned template manifest and template approval gate for future domains.
5. Make replay's initial-state equivalence a precondition; otherwise report not assessable.
6. Freeze a risk-based independent-verification sample plan before viewing results.
7. Make effectiveness claims conditional on thresholds agreed before validation; without thresholds, report measured performance only.
8. Distinguish structural evidence completeness from semantic validity and verdict correctness.

## 6. Owner decisions required to approve CHALLENGE

Please approve or revise these recommendations. In particular, justify:

- Which controls are truly common critical processing checks across every future template?
- Should template approval require a human owner and independent reviewer before any results can count?
- Which issue classes must trigger stop-work immediately versus a needs-review outcome?
- What confidence interval/reporting approach is appropriate once sample sizes are known?
- Are the proposed adversarial cases adequate to move to VALIDATE, or should any be removed/added?

No proposed adversarial case has been executed. VALIDATE must remain a separate stage and requires owner approval after this challenge artifact is accepted.
