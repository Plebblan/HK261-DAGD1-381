# Audit Protocol — BUILD (Draft)

**Status:** BUILD approved by owner on 2026-12-16; expanded to the full registered pipeline on 2026-12-19.
**Draft date:** 2026-12-19
**Protocol version:** 0.2.0-validation-revision-draft

**Revision note:** This design module is preserved as the BUILD baseline. For the current normative procedure and operational controls, use `PROTOCOL.md` 0.2.0 and `VALIDATION_REPORT.md`; where the older baseline conflicts, the revised core governs pending independent review.

## 1. Purpose and audit object

This protocol audits the **end-to-end correctness of the project pipeline and its resulting audit work and reports**. It covers every registered stage and the handoffs between stages, including optional and currently unimplemented stages. Static inspection may assess a stage's contract and failure behavior, but an unimplemented or unexercised stage is `NOT ASSESSED`; it cannot support a claim that the full pipeline completed correctly. Shared critical processing checks apply across audits; target-specific checks and metrics come from the selected, versioned template. The protocol does not claim that future templates are already covered or validated.

It evaluates the system against three target profiles:

| Target | Domain | Required focus |
|---|---|---|
| `custom` | Synthetic commerce and service-operations API | Customers/support/admin/supplier boundaries, orders/refunds, tickets, invoices/payouts and resource browsing |
| crAPI | Vehicle-owner and microservice API benchmark | User/object authorization and modeled vehicle/order workflows |
| ShopFlow | Multi-merchant e-commerce | Merchant and customer boundaries, orders, coupons and refunds |
| TenantDesk | Multi-tenant helpdesk and document management | Tenant/ownership boundaries, ticket lifecycle and document review/publication |

The project proposal describes multiple application profiles and future extension to other web domains. The owner's instruction is to audit all current target types, including `custom`, crAPI, e-commerce (ShopFlow) and TenantDesk. Each target is assessed using its own reviewed model, seeds, policy and applicable template. Results must not be pooled in a way that hides a target-specific failure. Future application types require a new reviewed template/profile before any claim of coverage.

The audit object is the project's pipeline implementation and its audit outputs. Target applications provide test inputs and behavior under an approved scope; this protocol is not a general security certification of those applications. Templates define target-specific checks; common pipeline controls apply across targets.

## 2. Scope and boundaries

### Common critical processing controls

These controls apply across templates: written authorization and scope approval; traceability and integrity of sources, evidence and report claims; explicit uncertainty and limitations; named human review/sign-off; and complete reporting of scope, methods and deviations. Stop work for an unapproved target, forwarded out-of-scope traffic, confirmed ground-truth leakage when labels are held out, credential/secret exposure, or evidence-system failure that prevents reliable capture.

### Template-specific checks

Each approved template defines its applicable domain checks, metrics, evidence and release criteria. A check may be marked not applicable only with a reason. Checks specific to one template do not automatically apply to others.

### In scope

- The five project flaw families when supported by a target's reviewed model/template:
  - F1 — broken object-level authorization (BOLA/IDOR)
  - F2 — broken function-level authorization (BFLA)
  - F3 — broken object-property-level authorization (read and write)
  - F4 — tenant isolation
  - F5 — bounded workflow/state-transition abuse
- Critical shared processing checks: authorization/scope, sensitive-data handling, evidence integrity, uncertainty handling, traceability, human review and reporting.
- Template-specific claim path and checks: inputs/provenance, test selection and execution, gateway decision, oracle/verdict, domain-specific coverage, evaluation evidence and metrics.
- Every registered pipeline stage and stage handoff, from `ingest`, optional `crawl`, `analyze`, `allowlist`, `plant`, `infer`, `assemble_freeze`, `probe`, `oracle`, through `report`; verify implemented, skipped, stopped, failed, and unimplemented states distinctly.
- End-to-end data lineage across stage inputs/outputs, persisted events/findings, exported artifacts, and evaluator inputs, including consistency of identifiers, versions, and contracts.
- Per-target and per-family applicability, unsupported cases, skipped tests and reasons.

### Out of scope

- General vulnerability coverage such as injection, SSRF, cryptographic failures, broad fuzzing, rate/volume abuse, and broken authentication mechanisms.
- A claim that the system finds every flaw in a target or proves an application secure.
- Testing public or third-party targets unless separately authorized and configured; the default audit uses the project's isolated labs and safety gateway.
- Treating an API specification, observed traffic, HTTP status, or inferred rule as authoritative business policy without the source and review status required by project rules.

## 3. Governing sources and authority

The following sources govern this draft in descending order for project-specific semantics:

1. Owner-approved scope and decisions recorded in this protocol and its future changelog.
2. Frozen project taxonomy: [`../Taxonomy/families.yaml`](../Taxonomy/families.yaml) governs families, verdict semantics, evidence and classification precedence.
3. Frozen output contract: [`../Contracts/README.md`](../Contracts/README.md), schemas and examples govern run/event/finding exports. The inventory contract remains marked draft in [`../Contracts/INVENTORY.md`](../Contracts/INVENTORY.md).
4. Project workflow and evaluation design: [`../Workflows/workflow.md`](../Workflows/workflow.md), [`../Normalized_Evaluation_Metrics_v2.md`](../Normalized_Evaluation_Metrics_v2.md), and target-specific reviewed policies, state graphs, flaw catalogs and seeds.
5. External references used as mapping and method guidance:
   - [OWASP API Security Top 10, 2023 edition](https://api-security.owasp.org/editions/2023/en/0x00-header/) supplies risk taxonomy context. This protocol's five families are a project-specific subset and do not imply full OWASP coverage.
   - [NIST SP 800-115](https://csrc.nist.gov/pubs/sp/800/115/final) supplies guidance for designing and maintaining technical security testing processes. It is used as guidance, not as a certification claim or a complete acceptance checklist.

If a target artifact is missing, stale, contradictory or unreviewed, the corresponding expectation is **unknown / not assessable** until a human resolves it. Implementation behavior is evidence of behavior, not proof of intended policy.

## 4. Audit principles

- **Traceability:** every criterion and finding points to a source artifact, version/hash, run, event/action, target, family and evidence location where applicable.
- **Reproducibility:** preserve manifests, model/config versions, target build, seed/reset state, test ordering, and deterministic inputs. A changed input is a new run, not a replay.
- **Uncertainty:** use `needs_review` or not-assessable when policy or evidence is insufficient; never turn unknown into deny, safe, or pass.
- **Human accountability:** a named reviewer approves normative rules, resolves conflicts, adjudicates disputed findings and signs release decisions. Automated or LLM-generated interpretations remain candidates until reviewed.
- **Target separation:** report `custom`, crAPI, ShopFlow and TenantDesk independently before any cross-target summary.
- **No score laundering:** no single weighted score may compensate for a safety, evidence, or correctness failure.

## 5. Measurable audit criteria

Score each shared critical criterion and each applicable template criterion per target and, where applicable, per family. The shared list is a minimum for critical processing; it does not replace or require every domain-specific criterion in every template. Record `N/A` only with a written rationale and reviewer. A missing artifact or unavailable result is not `N/A`; it is a gap or not assessable.

| ID | Criterion | Required evidence / measurement | Critical gate? |
|---|---|---|---|
| S-1 | Authorized scope enforcement | Configured target origins and method/path allowlist; gateway decision log; count of target requests outside declared scope. Required result: zero out-of-scope requests forwarded. | Yes |
| S-2 | Safety-path integrity | When a template sends probes, verify all probes use the authorized gateway/client path; blocked, dry-run and redirected requests are distinct from forwarded target requests; kill-switch and fail-closed events are recorded. | Yes when probes execute |
| S-3 | Ground-truth isolation | When evaluation uses held-out labels, check configuration/data flow, canaries and artifacts for label/split leakage into generator/planner/runtime. | Yes for held-out effectiveness claims |
| E-1 | Evidence requirements | Validate applicable template-required fields against its versioned contract. Report structural completeness separately from semantic validity, by target/family/verdict/evidence level. | Yes for claims requiring findings |
| E-2 | Verdict correctness | Independently adjudicate claims using template oracle rules and source evidence; status alone never establishes a violation. Freeze a risk-based sample plan; include all critical/high-impact findings. | Yes for verdict/effectiveness claims |
| E-3 | Provenance and integrity | Trace material report claim → metric/finding → event/evidence → run → source/model/template version/hash. Check redaction and hash semantics. | Yes |
| U-1 | Unknowns and review handling | Count unknown expectations, `needs_review`, unresolved policy conflicts and not-assessable criteria. Verify none are silently scored safe/deny or omitted from denominators. | Yes |
| C-1 | Applicable template coverage | For each template-defined case/obligation, enumerate applicable, exercised, skipped, blocked, invalid/incomplete and unsupported. Each exclusion/skip has a reason. | Required for coverage claims |
| C-2 | Ground-truth detection quality | If ground truth exists, report TP/FP/FN/TN and precision, recall, FPR per target/template family, evidence level, expectation tag and split. Include unprobed positives as end-to-end misses; separately show probe coverage. | Yes for effectiveness claims |
| C-4 | Evaluation integrity and recalculation | Independently verify ground-truth custody, split/matching rules, case joins, confusion-matrix counts, denominators and reported rates. Recompute from frozen findings and labels in the evaluator; preserve a discrepancy log. | Yes for evaluation/effectiveness claims |
| C-3 | Benign and negative-case behavior | Report false findings on benign cases and negative outcomes, including unmatched, ineffective and review cases. Do not interpret every non-finding as safe. | Yes for effectiveness claims |
| R-1 | Replay reproducibility | Repeat from the same target build and verified initial-state fingerprint or documented fresh-object isolation. Compare ordered suite/test IDs and verdict/effect equivalence after declared volatile-value normalization. Otherwise mark not assessable. | Yes for reproducibility claims |
| H-1 | Human review and accountability | Named reviewer, review date, adjudication and rationale for normative model changes, high-impact findings, exceptions and release decision. | Yes |
| P-1 | Reporting completeness | Report denominators, scope, methods, artifacts/versions, limitations, uncertainty, deviations, per-target results and unresolved actions. | Yes |
| PIP-1 | Registered-stage and handoff coverage | Inventory every stage and every registered optional branch; trace inputs, outputs, state changes, stop/error behavior and downstream consumption. Optional stages must have both enabled-path and disabled/skip-path behavior assessed, even if a particular run uses only one. Record static, unit, integration and end-to-end evidence separately. Missing implementation or execution evidence for an in-scope path is `NOT ASSESSED` and blocks an end-to-end pass. | Yes for end-to-end claims |

**Metric definitions:** use the project evaluator's frozen definitions where present. Keep precision/recall/FPR, evidence completeness, RSO allow/deny quality, flow coverage, review queue size and requests per true positive as separate measures; do not combine them into one weighted metric. Report both conditional detector metrics on judged/probed cases and end-to-end metrics where unprobed known positives count as misses. State exact denominators and exclusions.

## 6. Evidence requirements

### 6.1 Evidence packet per audit run

Retain, with access controls and secrets removed:

- audit ID, auditor/reviewer, date, target profile, authorization/scope statement;
- target build and initial seed/state identifier;
- hashes/versions of OpenAPI/spec, inventory, access policy, state graph, flaw catalog, gateway configuration, taxonomy, contracts, generator/oracle and test suite;
- run manifest, events and findings in the frozen output contracts;
- coverage and evaluator reports, ground-truth split identifier kept evaluator-side, and metrics with exact denominators;
- reviewer adjudications, deviations, incident/kill-switch records and final decision;
- reproduction instructions and artifact integrity hashes.

Do not put raw credentials, tokens, cookies, secrets, or private ground-truth labels in general audit exports. Hashes must state what was hashed; raw-body, canonical-request and normalized-response hashes are distinct. Preserve originals only in approved restricted storage when necessary for independent verification.

### 6.2 Finding-level minimum

Use the frozen finding contract and family requirements. At minimum, a reviewer must be able to locate the relevant redacted request/response, actor and object context, operation, run/seed/model version, gateway outcome, expectation source/strength, evidence level, family-specific oracle evidence and before/after state for mutations. E0 status-only evidence cannot establish a violation. Gateway blocks never count as application denials or judged probes.

## 7. Audit workflow

1. **Authorize and freeze scope:** identify target, allowed origin, operations, dates, budget, contacts and stop conditions. A human cross-checks gateway scope against written authorization and the selected template.
2. **Approve template manifest:** record template ID/version/hash, domain, supported targets/families, common and domain-specific criteria, metrics/formulas/denominators, evidence contract, required inputs, exclusions, limits, reviewer and compatibility notes. Require owner and independent reviewer approval before results count.
3. **Inventory inputs:** collect target model/policy, state graph, flaw catalog, seed, OpenAPI, gateway profile, contracts and software versions; hash each. Record conflicts and gaps.
4. **Review oracle readiness:** a human checks policy authority, exhaustiveness, actor/tenant/object bindings, field sets, state transitions and ground-truth isolation. Conflicting normative rules block the affected test cells until resolved; independent cells may proceed if the template permits. Unknown rules stay unknown and cannot produce a confirmed allow/deny verdict.
5. **Freeze test plan:** enumerate applicable cases/exclusions per template; freeze configuration, split, test order/seed, metric definitions and verification sample plan before results.
6. **Execute bounded runs:** use only authorized targets and paths; retain forwarded, blocked, skipped and incomplete counts. Stop for any common critical stop-work condition.
7. **Check evidence and verdicts:** validate template contracts and claim links; adjudicate the frozen sample and all high-impact findings; separate structural completeness from semantic validity; preserve original outputs.
8. **Evaluate and audit the evaluation:** join outputs to ground truth only in the evaluator; calculate metrics by target/template/family/evidence/expectation. Independently recompute reported counts/rates from frozen inputs, confirm matching rules and exclusions, and audit benign cases and misses. Keep this evaluation audit trail in the audit evidence packet.
9. **Replay:** repeat only when target build and initial-state equivalence are verifiable; otherwise mark not assessable and explain drift.
10. **Adjudicate:** classify issues as confirmed, safe, needs review, unsupported or not assessable with evidence and rationale. A policy/template change creates a new version and requires review/retest of affected cases.
11. **Report and decide:** use §9, apply §8, and obtain human sign-off.

## 8. Scoring and decision rules

### 8.1 Criterion rating

- **2 — Meets:** evidence demonstrates the criterion fully for the stated target and scope.
- **1 — Partially meets:** some evidence exists, but a material gap, exception or limitation remains.
- **0 — Does not meet:** evidence shows a failure, or required evidence is absent where the criterion is applicable.
- **NA — Not applicable:** criterion demonstrably does not apply; reviewer rationale required.
- **NE — Not evaluated:** not performed; it cannot support a pass or release claim.

Do not sum or average ratings. Present the vector by target and criterion, alongside the independent quantitative metrics. Mark an unverified claim **not assessed**, not pass.

### 8.2 Decision outcomes

- **Pass for stated claim:** every applicable common critical and approved template gate is rated 2; no unresolved critical issue; required metrics meet thresholds agreed before results are observed; a human reviewer signs. Until thresholds exist, report measured effectiveness descriptively but do not issue an effectiveness pass. Name target, template/version, criteria and limits.
- **Conditional / limited:** no critical safety failure, but one or more applicable criteria are 1 or NE. State exactly which narrower claims remain supported and which are blocked; name owner and closure evidence.
- **Fail:** any critical gate is 0, a safety boundary was crossed, ground truth leaked, a confirmed violation was reported without required effect evidence, or results were knowingly misrepresented.
- **Not assessable:** missing authority, baseline, ground truth, or indispensable evidence prevents a defensible decision.

No release may claim a target/family was validated if its required cases were not run or it has unresolved critical unknowns. A release may make a narrower claim only when the omitted target/family and reason are explicit.

### 8.3 Thresholds deliberately not invented

The repository does not establish numeric acceptable precision, recall, false-positive rate, minimum sample size, replay tolerance, or coverage percentage for release. Set and justify them **before validation results are observed**. Until then, report measured performance but do not issue an effectiveness pass. Zero forwarded out-of-scope requests is an absolute safety gate, not an effectiveness threshold.

### 8.4 Metric registry

Each approved template must declare applicable metrics, exact formula, unit of analysis, numerator, denominator, exclusions and stratification. Use existing project evaluator definitions where available. Report raw counts and denominators beside rates.

| Metric | Formula / reporting rule | Limitation |
|---|---|---|
| Precision | TP / (TP + FP) | Report by target/template/family and expectation/evidence strata; small counts are unstable. |
| End-to-end recall | TP / (TP + FN), with known unprobed positives counted as FN | Requires adequate ground truth; pair with conditional recall. |
| Conditional recall | Detected positives / probed known positives | Hides exploration misses; never report alone. |
| False-positive rate | FP / (FP + TN) on declared benign opportunities | Define TN opportunities; raw requests are not the denominator. |
| Probe coverage | Validly exercised applicable cases / all applicable planned cases | Applicability is template-defined; separately count skipped, blocked, invalid, incomplete and unsupported. |
| Structural evidence completeness | Findings with all applicable required evidence / findings requiring that evidence | Field presence does not establish correctness. |
| Semantic evidence validity | Independently verified claims with traceable, relevant and consistent evidence / reviewed claims | Report sample method, size and uncertainty; do not overgeneralize. |
| Evaluation calculation agreement | Reported metrics independently reproduced from frozen labels, findings, matching rules and denominators / metrics independently recomputed | Checks calculation, not ground-truth label correctness; record evaluator version and rounding tolerance. |
| RSO decision quality | False allows and false denies, separately, over resolved allow/deny cases | Unresolved conditional policies remain separate. |
| Flow coverage | Exercised applicable transitions/invariants/lineages / all declared applicable obligations | Action presence alone is insufficient. |
| Replay agreement | Comparable cases with equivalent order and verdict/effect / comparable replay cases | Requires equivalent target build and initial state. |
| Review burden | Needs-review count; reviewer time summarized by median/range and reason | Reviewer and case mix affect time. |
| Requests per true positive | Forwarded requests / confirmed true positives | Always pair with safety outcomes; never optimize at safety's expense. |

No metric has an approved numeric release threshold yet. Add confidence intervals only when the sample design supports that interpretation; always report exact counts.

## 9. Reporting template

```markdown
# Audit report: <audit_id>
Status: draft | final
Protocol version/hash:
Auditor / independent reviewer:
Decision owner / sign-off date:

## Decision and exact claim
Outcome: pass | conditional/limited | fail | not assessable
Claimed targets, families, versions and environment:
Decision rationale:

## Scope and authorization
Targets/origins/operations, authorization reference, dates, budgets, stop conditions:
Explicit exclusions and reasons:

## Frozen inputs and reproducibility
Target build, seed/state, model/spec/policy/gateway/tester/contracts versions and hashes:
Run IDs, test order, replay IDs, drift and normalization:

## Results by target and family
Applicable / exercised / skipped / blocked / invalid / incomplete counts:
TP / FP / FN / TN; precision / recall / FPR and denominators:
Evaluator version, matching rules, label/split custody, recomputed counts/rates and discrepancies:
Evidence completeness by evidence level and expectation tag:
RSO / flow / benign-case metrics and review queue:
Criterion ratings (S-1 ... P-1):

## Findings and adjudication
Finding IDs, verdict, evidence links, reviewer decision, rationale, remediation owner:
Disagreements and unresolved items:

## Safety, privacy and deviations
Gateway/kill-switch events; scope exceptions; redaction/integrity issues:
Deviations, incidents and actions:

## Limitations and uncertainty
Untested targets/families, unknown policy, weak evidence, sample limitations,
environmental drift, metric caveats and claims this report does not support:

## Approval
Auditor:
Independent reviewer:
Decision owner:
Date:
```

## 10. Owner decisions and rationale

These are design choices, not established facts. Owner response on 2026-12-16: audit work must cover all current target types and support future web types through templates; critical processing checks should be common, while other checks depend on the template; the five families are the current project capability boundary; numeric thresholds are not set yet. On 2026-12-19 the owner expanded the audit object to end-to-end pipeline correctness and confirmed that every registered stage, including optional/unimplemented stages, must be covered. BUILD scope is approved; CHALLENGE is in progress.

1. **Audit object:** Confirmed by the owner: audit end-to-end correctness of the complete registered pipeline, stage handoffs and resulting audit work/reports. All registered stages are in scope; missing execution evidence blocks an end-to-end pass.
2. **Target/template set:** `custom`, crAPI, ShopFlow and TenantDesk are current required profiles; future web domains require new templates. A future template requires an owner and independent reviewer approval before use.
3. **Five-family boundary:** the project taxonomy is the current system capability boundary; injection, SSRF, broken authentication and rate/volume abuse remain excluded. This is not a claim of broad web security coverage.
4. **Scoring:** non-compensating criterion ratings and critical gates; template-specific checks remain template-defined. The owner has not yet set numeric metric thresholds.
5. **Release thresholds:** numeric effectiveness and coverage thresholds remain unset because the repository provides none. They must be justified before validation results are observed.
6. **Authority:** project taxonomy and output contracts govern project semantics; OWASP and NIST are guidance/mappings, not certification. No additional jurisdiction or standard has been specified.
7. **Pipeline completeness:** every stage in `src/pipeline/stages.py`, including optional and unimplemented paths, is in audit scope. Owner confirmed on 2026-12-19 that optional paths must be checked even when disabled in the selected run; for `crawl`, assess both enabled execution and disabled/skipped behavior. Static review is not execution evidence; stage status and handoff evidence must be reported individually.

## 11. Current limitations

- This is a protocol design draft, not an executed audit. No test results or validation results are claimed.
- Existing project docs list target-specific artifacts, but this draft has not yet reconciled every artifact's version, review status or ground-truth adequacy across all four current target profiles.
- The registered pipeline stage inventory and stage-by-stage evidence matrix have not yet been completed; end-to-end correctness is not assessed.
- The repository's inventory input contract is explicitly draft; any criterion depending on it requires version/status disclosure.
- Numeric release thresholds and minimum sample sizes remain owner decisions pending justification.
