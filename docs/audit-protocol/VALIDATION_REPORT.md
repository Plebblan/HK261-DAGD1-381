# Protocol Validation Report — 0.2.0 validation revision

**Validation date:** 2026-12-16  
**Scope:** Original 0.1.3-draft protocol package, checker implementation, six checker unit tests, available representative suite and truth manifests.  
**Method:** Static code/document inspection plus execution of the existing CLI unit tests. No live target audit, independent human review, ground-truth join, or deployment was performed.

## Finding dispositions

| Finding | Disposition | Verification and justification | Required closure |
|---|---|---|---|
| IR-01 Hash/integrity semantics | **Accept — Critical** | `G-01` compares the two declared `allowlist_hash` strings; it does not hash file bytes. `R-03` checks existence and path containment, not digests. The self-consistent substitution described by review is possible. | Independently trusted signed/frozen digest manifest, recomputation for every artifact/source, mutation/symlink/duplicate tests, custody record. |
| IR-02 Metrics/joins | **Accept — Critical** | `M-01` derives rates from `case_detection` counts in the same metrics file; `M-02` checks field presence/type only; `M-03` is always `NOT_ASSESSED`. No case-level labels or joins are loaded. | Frozen evaluator inputs, independent case-level reconstruction, count/schema/scope reconciliation and adversarial join tests. |
| IR-03 Redaction coverage | **Accept — High** | Detector checks selected key names and bearer strings only. It omits URL query/userinfo, Basic auth, arbitrary fields and encoded values. Its clean result says “no unredacted values detected,” which overstates heuristic scope. | Redaction contract, synthetic canary/encoding tests, human review, and calibrated language. |
| IR-04 Malformed/empty evidence | **Accept — High** | Event metadata is dereferenced as a mapping without validation; malformed string/list metadata can raise `AttributeError`. Empty traces pass event-loop checks vacuously. Missing redacted payload keys are not required. Python `bool` passes integer count checks. | Schema-first validation, fail-closed controlled errors, empty-run reconciliation and regression tests. |
| IR-05 Authorization/scope comparison | **Accept — High** | `G-02` compares requests only to generated allowlist entries; `G-03` compares host to that same allowlist's scope. Path matching drops query strings and accepts any segment for placeholders; `*`/`/**` match broadly. No written authorization input is consumed. | Independently frozen authorization scope plus router-consistent URL handling and adversarial scope tests. |
| IR-06 Status vocabulary/decision precedence | **Accept — High** | Protocol, BUILD and release documents use multiple status vocabularies; conditional/pass/not-assessed precedence is not fully operationalized. | Normative statuses and precedence added to revised protocol §0; independent table-driven agreement tests remain required. |
| IR-07 Reviewer and sampling reproducibility | **Accept — High** | Independent review and risk sampling are stated, but qualification/conflict rules, deterministic selection and retention of sampling frame/seed are not operationally specified. | Revised common controls require competence/conflict declarations and frozen reproducible sample; test and human approval remain open. |
| IR-08 Truth-set quality/denominators | **Accept — High** | Protocol does not fully define opportunity units, aliases, unknown/open-world labels or truth updates. Available `custom_1` manifest reports 31 disabled planted cases and sample records carry `pending-human-review`; they cannot support a validated effectiveness result. | Revised evaluation controls define these requirements; target-specific truth review and effectiveness validation remain blocked. |
| IR-09 Prompt injection | **Accept — High** | Package lacks a concrete evidence-as-untrusted-data/tool isolation control and injection tests. | Revised common controls require data/instruction separation, tool restriction and direct citation checks; test execution remains open. |
| IR-10 Custody/reproducibility | **Accept — High** | Prose asks for hashes/IDs, but checker does not verify source digests, trusted timestamps, signatures, event completeness or custody. | Revised §3.1 sets minimum custody/hash procedure; implement and test enforcement before release. |
| IR-11 Scope and source traceability | **Accept — Moderate** | Profiles are explicitly unapproved; package-level sources/assumptions are not mapped per requirement. Release criteria demand a trace matrix but none existed. | This revision adds `TRACEABILITY.md`; owner and independent reviewer must validate every mapping before release. |
| IR-12 Obligation universe completeness | **Accept — Moderate** | Applicability delegated to templates without minimum obligation dimensions; self-declared coverage could conceal omissions. | Revised §5 requires actor/object/operation/state/boundary and applicable concurrency dimensions plus independent challenge. Validate against each profile. |
| IR-13 Suite scope/coverage | **Accept — Moderate** | Six tests are basic and omit the cited adversarial surfaces. Existing `TEST_SUITE.md` records 19/19 as a single-reviewer desk check; V-20 is explicitly unvalidated. | Expanded tests below; only six CLI unit tests were executed in this validation. Independent execution remains a release blocker. |

No finding is rejected. Acceptance means the weakness is present in the reviewed artifact or its stated process; it does not assert a live target is vulnerable or that a particular stored run was altered.

## Executed tests and results

| Test | Type | Execution | Result | Evidence/meaning |
|---|---|---|---|---|
| Existing `tests.test_audit_protocol_cli` | Normal/boundary/negative smoke | `python3 -m unittest tests.test_audit_protocol_cli -v` | **PASS 6/6** | Confirms the current six tests run. Does not validate case joins, custody, authorization, semantic correctness or redaction completeness. |
| ADV-01 stale self-asserted hash | Adversarial checker probe | Mutated allowlist bytes while retaining matching claimed hash fields | **FAIL (vulnerability reproduced)** | Checker returned `G-01 PASS`. |
| ADV-05 wildcard scope | Adversarial checker probe | Replaced allowlist entry with method `*`, path `/**` | **FAIL (vulnerability reproduced)** | Checker returned `G-02 PASS` for the event. |
| ADV-04 malformed metadata | Negative checker probe | Set event metadata to string | **FAIL (vulnerability reproduced)** | `audit_run` raised uncaught `AttributeError`. |
| ADV-04 empty trace | Negative checker probe | Replaced trace contents with empty file | **FAIL (vulnerability reproduced)** | `T-02`, `T-03` and `G-02` all returned `PASS` on zero events. |
| V-01–V-19 dispositions | Desk check | Existing `VALIDATE.md` record only; not rerun here | **Historical 19/19 single-reviewer** | Not independent execution; expected cases were authored from known rules. |
| V-20 metric/join validation | Adversarial | Not executed | **NOT ASSESSED** | Requires frozen labels and joins; checker only receives summarized metrics. |
| Ground-truth readiness, `custom_1` | Evidence inspection | Read manifest and sample JSONL records | **BLOCKED for effectiveness** | 31 planted cases disabled; sample classification records say `pending-human-review`; this is not a validated positive/negative result set. |
| crAPI/custom truth manifests | Evidence inspection | Read manifest metadata | **LIMITED** | Manifests expose source hashes/counts and flag modes, but no independent label audit/join was performed. |

## Validation suite status

The expanded case matrix is in [`TEST_SUITE.md`](TEST_SUITE.md). Cases tagged **PROPOSED — NOT EXECUTED** are required work, not results. In addition to the six unit tests, four synthetic probes were executed and reproduced the stated checker vulnerabilities. No target traffic was sent and no new ground-truth labels were created.

## Evaluation against quality dimensions

| Dimension | Result | Basis |
|---|---|---|
| Correctness | **Partial / release-blocking gaps** | Existing tests confirm limited intended behavior; critical integrity, metric-join, schema and scope weaknesses are verified. |
| Consistency | **Improved in draft; unvalidated** | Revised protocol defines a single normative status vocabulary and precedence. Independent adjudicator agreement has not been tested. |
| Evidence traceability | **Insufficient for release** | Traceability requirements are now explicit and mapped, but no trusted manifest/custody enforcement or end-to-end claim audit was executed. |
| Robustness | **Insufficient for release** | Malformed/empty artifacts and several adversarial inputs remain untested and checker currently has known weaknesses. |
| Reproducibility | **Partial** | The six unit tests reproduce locally; reviewer sampling, immutable evidence custody, and equivalent target replay are not demonstrated. |

## Release outcome

**Recommendation: FAIL for v1.0 release.** The revised draft is useful for further validation, but both critical findings (IR-01, IR-02), multiple high-severity findings and mandatory human approvals remain open. This recommendation does not authorize deployment. Release v1.0 requires all criteria in `RELEASE_CRITERIA.md` to pass demonstrably and explicit human approval.
