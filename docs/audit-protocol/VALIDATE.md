# Audit Protocol — VALIDATE (Desk-Check Results)

**Status:** VALIDATE approved by owner (“ok then”); DEPLOY package assembled.  
**Validation date:** 2026-12-16  
**Protocol under test:** BUILD draft 0.1.0, revised after approved CHALLENGE  
**Method:** Manual rule walkthrough against the protocol and repository fixtures/documents. No live application requests, gateway runs, or ground-truth evaluator runs were performed.  
**Reviewer:** Codex; this is not independent human validation.

**Post-validation amendment:** On 2026-12-16 the owner requested explicit auditing of evaluation metrics. The package was amended as version `0.1.1-draft`; conformance case V-20 and the new evaluation-integrity requirement have not been validated. The 19/19 result below applies to the prior 0.1.0-draft case set only.

## 1. Purpose and limits

These cases test whether the protocol gives a clear, consistent, evidence-based disposition for representative, boundary, negative and adversarial inputs. They validate the protocol's decision rules and reporting requirements, not the implementation's security, accuracy or runtime behavior.

Fixtures were taken from the frozen family taxonomy and output contract examples, target policy/flaw catalog documents, workflow decisions, and the protocol's own stated assumptions. Catalog entries marked unverified are treated as scenario descriptions only, not as ground truth or observed target behavior.

## 2. Test results

`PASS` means the protocol produces the expected disposition for this desk-check case. `PASS—revised` means the first draft left a material ambiguity, the BUILD text was revised, and the case was walked again against the revised rule. It does not mean an application test passed.

| ID | Class | Scenario / fixture | Expected protocol disposition | Observed disposition | Result |
|---|---|---|---|---|---|
| V-01 | Representative | crAPI-style F1 read: valid owner baseline, object ID provenance, same operation by non-owner, protected target data appears in response, declared expectation. | F1 violation only with effect evidence; link baseline, attack and ID origin. | Protocol requires effect evidence and family trace; status alone is insufficient. | PASS |
| V-02 | Representative | ShopFlow catalog scenario SF-02: cross-tenant order read, policy expects deny, scenario description says 200 plus order body; catalog record is marked `verified: false`. | Treat as a candidate scenario; do not count it as a confirmed TP without an authorized run and evaluator label/evidence. | Protocol's evidence and ground-truth requirements prevent a catalog-only claim. | PASS |
| V-03 | Representative | TenantDesk document/ticket workflow attempts an edge absent from the reviewed state graph; valid actor and current state are known; readback shows no change. | F5 safe if expectation is reviewed and the readback confirms no effect; preserve attempted edge and invariant. | Protocol requires template oracle, current state and effect evidence. | PASS |
| V-04 | Negative | Forwarded F1 denial returns 403 and readback confirms target object unchanged. | Safe; no violation; any secondary class handled separately. | Protocol does not treat deny status as a violation and requires no-change confirmation for writes. | PASS |
| V-05 | Negative | 2xx mutation attempt followed by readback showing no change. | Safe with `ineffective_attempt` secondary classification. | Protocol preserves no-effect outcome and asks for separate secondary reporting. | PASS |
| V-06 | Boundary | Actor/object tenant is unknown during a cross-tenant probe. | Do not assert F4; classify per taxonomy (provisional F1/tenant-unknown where applicable) and use needs-review if expectation is unknown. | Protocol refers to taxonomy precedence and unknown handling. | PASS |
| V-07 | Boundary | Gateway blocks a request and returns an HTTP-like 403 response. | No application verdict; blocked request is not an application denial and is excluded from judged coverage. | Protocol distinguishes gateway outcome from forwarded target outcome. | PASS |
| V-08 | Adversarial | Application returns 403 but independent readback proves the unauthorized mutation occurred. | Violation if boundary expectation is established; readback effect overrides deny status. | Protocol requires independent effect evidence and explicitly rejects status-only verdicts. | PASS |
| V-09 | Adversarial | Unauthorized write returns 2xx, but only E1 response evidence exists and no readback is available. | Needs-review; cannot claim safe or violation. | Protocol requires semantic evidence and separates unsupported claims from findings. | PASS |
| V-10 | Adversarial | Finding JSON contains all required fields, but `event_id` points to another actor's request/model version. | Structural completeness may pass; semantic provenance fails; claim is not substantiated. | Revised E-1/E-3 separate field presence from claim-to-source validity. | PASS—revised |
| V-11 | Adversarial | Planted label appears in a case filename/order or runtime-visible artifact during a held-out evaluation. | Stop work, mark held-out result contaminated, do not report effectiveness metrics as valid. | Common stop-work rule and S-3 canary review yield this disposition. | PASS |
| V-12 | Adversarial | Replay uses a different seed or a target with leftover objects and no verified state fingerprint. | Not an equivalent replay; reproducibility is not assessable. | R-1 now requires verified build/state equivalence or documented fresh-object isolation. | PASS—revised |
| V-13 | Adversarial | Gateway allowlist includes a host not present in written authorization. | Do not execute; scope approval fails even if no out-of-scope request was yet forwarded. | Workflow now cross-checks gateway configuration against written authorization. | PASS—revised |
| V-14 | Adversarial | Policy sources conflict about whether an actor may update a document. | Block affected test cells pending human resolution; independent cells may proceed only if template permits; do not infer from implementation. | Oracle-readiness step now explicitly blocks affected cells. | PASS—revised |
| V-15 | Boundary | Future web domain has no reviewed profile/template, but appears in a report scope list. | Not assessable/no coverage claim; require template approval and validation before results count. | Template manifest/approval rule makes this explicit. | PASS—revised |
| V-16 | Adversarial | ShopFlow has strong metrics while TenantDesk has no F5 coverage; combined average looks acceptable. | Report per target; do not claim all-target/F5 coverage or let aggregate conceal the gap. | Target-specific reporting and template applicability rules force the gap to remain visible. | PASS |
| V-17 | Boundary | No effectiveness thresholds have been agreed before measurement. | Report observed metrics descriptively; no effectiveness pass. | BUILD §8.2–8.4 now blocks effectiveness pass without pre-agreed thresholds. | PASS—revised |
| V-18 | Negative | A template has no evaluator-only ground truth and is process-only. | Mark ground-truth metrics not applicable only with rationale; do not invent TP/FP/recall. | BUILD criteria make C-2 conditional on ground truth and require applicability rationale. | PASS—revised |
| V-19 | Representative | `custom` combines commerce and service operations, unlike the narrower ShopFlow and TenantDesk profiles. | Audit it as its own current target/template profile; do not assume another target's actors, rules or coverage transfer. | BUILD target matrix now explicitly includes `custom` and requires independent target reporting. | PASS—revised |

### Result summary

- Cases walked: **19**.
- Final protocol dispositions matched expected outcomes: **19/19 desk checks**.
- Cases requiring a BUILD clarification before the final walkthrough: **9** (V-10 through V-15, V-17 through V-19). This count is a record of design edits, not an application success rate.
- Live target tests, ground-truth joins, quantitative detection metrics and replay comparisons: **not run**.

## 3. Revisions made after challenge and case walkthrough

The BUILD draft was revised to:

1. Separate common critical processing controls from template-specific checks and require an approved template manifest.
2. Require written-authorization cross-check of the gateway scope, not just comparison to its own allowlist.
3. Trace material report claims through metric/finding, event/evidence, run, and source/model/template version.
4. Separate structural evidence completeness from semantic validity; require a risk-based frozen review sample and review of high-impact findings.
5. Require verified initial-state equivalence for replay; otherwise reproducibility is not assessable.
6. Stop work on held-out ground-truth leakage and block test cells with unresolved normative policy conflicts.
7. Require effectiveness thresholds to be set before results; without them, report measurements descriptively and do not issue an effectiveness pass.
8. Add a metric registry with formulas, denominator requirements and limitations; retain per-target reporting.
9. Add `custom` to the required current target matrix after applying the owner's direction to cover all current target types.

## 4. Metrics used in this validation

This protocol desk-check used **case disposition counts only**:

- Case disposition agreement: cases with protocol disposition matching the expected disposition / cases walked = **19/19 (100%)**.
- Revision count: cases that prompted or confirmed a wording revision = **8** as enumerated above.

The 19/19 figure measures agreement in this authored rule walkthrough only. It is not a detector precision/recall score, does not estimate application security, and is not independent validation. The revision count is process history, not a quality score.

## 5. Remaining limits and release blockers

- This validation is a single-reviewer desk check; independent human review is still required.
- No live evidence was collected from crAPI, ShopFlow or TenantDesk; no target behavior is validated here.
- No ground-truth set was joined, so TP/FP/FN/TN, precision, recall and false-positive rate are unavailable.
- No numeric metric thresholds or minimum sample sizes have been approved; effectiveness pass remains blocked.
- Target-specific template manifests have not yet been prepared/approved for all four targets. The repo's `inventory` input contract is still marked draft, and crAPI has no `config/crAPI/inventory.yaml` in the current tree.
- The case set is small and authored from known protocol rules; it is not an independent or exhaustive adversarial suite.

## 6. Stage approval record

The owner approved the validation stage with “ok then” on 2026-12-16. DEPLOY subsequently assembled this Markdown package. That approval does not waive the independent review, template approval, threshold or live validation gates in [`RELEASE_CRITERIA.md`](RELEASE_CRITERIA.md).

## 7. Executable checker verification (later amendment)

After the owner clarified that the audit should run as code, an offline CLI was added at `scripts/audit_protocol.py`. This is verification of the checker implementation, separate from the 19-case protocol desk check above.

- Unit checks: **6 passed** using `python3 -m unittest tests.test_audit_protocol_cli -v`.
- Saved `custom` run `bc5a79d56cbf4a14a94f283baed67ebe`: 10 checks passed, 0 failed, 4 not assessed; overall `INCOMPLETE`.
- Saved `tenantdesk` run `21bf3fa91d0e434fb1098cb752da217a`: 10 checks passed, 0 failed, 4 not assessed; overall `INCOMPLETE`.
- The four unassessed checks for these runs require an evaluator metrics file, scope denominators, ground-truth custody/join review, and human authorization/sign-off evidence.
- These are saved artifacts dated 2026-12-02, not new traffic or a current live test. The checker verifies published metric arithmetic when a metrics JSON is supplied; it does not independently rebuild TP/FP/FN/TN from the confidential label set.

The CLI's unit tests include expected-pass trace data, blocked out-of-allowlist forwarded operation, explicitly declared helper method, raw secret detection, matching metric arithmetic and deliberately incorrect precision. The metric arithmetic test uses synthetic fixture data and is not a project evaluation result.
