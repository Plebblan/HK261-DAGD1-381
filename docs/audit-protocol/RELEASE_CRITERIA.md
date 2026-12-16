# Release Criteria

This file separates release of the protocol document package from approval of a target template and from an effectiveness claim in an audit report.

## A. Protocol package release

All criteria must pass before changing package status from draft to released:

- **P-REL-1 — Owner approval:** owner approves scope, common critical controls, package structure and limitations.
- **P-REL-2 — Independent review:** a human reviewer not responsible for authoring the package reviews requirements, sources, examples and decisions.
- **P-REL-3 — Traceability:** each requirement maps to a source, owner decision or explicitly labeled project assumption.
- **P-REL-4 — Suite:** all protocol conformance cases have recorded outcomes; no unresolved critical ambiguity or failure remains.
- **P-REL-5 — Maintenance:** package version, changelog, owner, review cadence/trigger and change control are recorded.
- **P-REL-6 — Adversarial robustness:** all Critical and High cases in `TEST_SUITE.md` are executed against the checker and manual procedure; no unresolved critical/high failure or unapproved waiver remains.
- **P-REL-7 — Integrity and evaluation:** artifact/source digest verification uses an independent trust anchor; case-level evaluator joins and denominators are independently reconstructed and tested.
- **P-REL-8 — Deterministic disposition:** two qualified independent reviewers agree on table-driven decision cases and sample selection is reproducible.
- **P-REL-9 — Evidence handling:** redaction/canary and prompt-injection cases pass; custody and retention controls are evidenced.
- **P-REL-10 — Human release approval:** named owner and independent human reviewer approve the exact version/hash; deployment approval is recorded separately and occurs before deployment.

Current state: **0.2.0 validation revision draft**. Six checker unit tests passed on 2026-12-16. Critical/high adversarial tests, trusted hash verification, case-level label/join validation and independent human review remain open. The profiles are not approved templates. No saved-run or target validation is claimed by this revision. P-REL-1 through P-REL-10 are not all demonstrably satisfied; v1.0 release is blocked.

## B. Template approval

Before results for a target count toward an audit claim:

- A complete template manifest exists, with owner and independent reviewer approval.
- Written target authorization and template scope agree.
- Normative sources, expected outcomes, applicable cases, evidence rules, metrics and denominators are frozen.
- Required target inputs and ground-truth custody are reviewed; conflicts and unknowns are explicit.
- The applicable protocol test suite and template-specific validation suite pass, or deviations are approved and clearly limit claims.
- Test budget, stop conditions, sampling plan and reviewer roles are fixed before outcome review.

Current state: no profile in `profiles/` is approved as an audit template.

## C. Process-conformance claim

A report may claim process conformance for a stated template/version only when:

- every applicable common critical control and approved template gate is rated 2;
- authorization, evidence integrity, uncertainty and human sign-off requirements are met;
- no unresolved critical issue remains;
- exclusions and not-assessable checks are disclosed and do not undermine the stated claim.

## D. Effectiveness claim

An effectiveness pass requires all process-conformance conditions plus:

- evaluator-only ground truth appropriate to the target and claim, with no leakage;
- pre-registered thresholds for metrics and minimum sample size, approved before observing outcomes;
- completed, auditable TP/FP/FN/TN matching rules and per-target/template results;
- adequate benign and planted cases, and separate reporting of probe coverage and end-to-end recall;
- metric uncertainty and known limitations reported;
- independent human adjudication of high-impact findings and the required risk-based sample.

Current state: **Blocked**. Thresholds, minimum sample sizes, approved target templates and live target validation are not yet available. Only descriptive measurements may be reported.

## E. Deployment approval

Deployment is a separate human gate. Before deployment, the decision owner must review the exact released package hash, validation report, unresolved limitations, rollback/withdrawal path and operational scope, then record explicit approval. No draft, conditional process result, checker PASS, elapsed time, or silence constitutes approval. This protocol validation does not grant deployment authorization.

## Stop-work and invalidation conditions

Stop immediately and preserve evidence if an unapproved target is contacted, out-of-scope traffic is forwarded, held-out ground truth leaks, credentials/secrets are exposed, or evidence capture fails in a way that prevents reliable reconstruction. Invalidate affected effectiveness results after ground-truth contamination, untracked semantic model changes, or unverified target/state drift. A human decision owner determines restart and scope.
