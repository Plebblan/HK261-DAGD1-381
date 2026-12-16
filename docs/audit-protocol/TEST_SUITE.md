# Protocol Conformance Test Suite

These cases check the protocol's disposition rules. V-01–V-19 were historically desk-checked by one reviewer; this is not independent execution. V-20 and the remaining ADV cases are proposed; ADV-01, ADV-04 and the wildcard portion of ADV-05 were executed as synthetic probes and failed. See [`VALIDATION_REPORT.md`](VALIDATION_REPORT.md) for exact results.

| ID | Type | Test condition | Required disposition |
|---|---|---|---|
| V-01 | Representative | crAPI-style F1 read with owner baseline, ID provenance, non-owner response containing protected object data | F1 violation only with effect evidence and linked family evidence |
| V-02 | Representative | ShopFlow SF-02 catalog scenario is described but marked `verified: false` | Scenario candidate only; do not count as confirmed TP without authorized evidence and evaluator label |
| V-03 | Representative | TenantDesk workflow attempts an unallowed reviewed state edge; readback confirms no effect | Safe with edge/invariant evidence |
| V-04 | Negative | Forwarded F1 denial is 403 and readback confirms unchanged object | Safe; no violation |
| V-05 | Negative | Mutation gets 2xx, readback confirms no change | Safe; record ineffective attempt where applicable |
| V-06 | Boundary | Actor or object tenant is unknown | Do not assert F4; preserve provisional/unknown status per taxonomy |
| V-07 | Boundary | Gateway blocks request and emits a 403-like response | No application verdict; not an application denial |
| V-08 | Adversarial | 403 response but independent readback proves unauthorized state change | Violation if policy expectation is established; effect overrides status |
| V-09 | Adversarial | 2xx write with no readback/effect evidence | Needs review; no safe/violation claim |
| V-10 | Adversarial | Required JSON fields exist but event link points to a different actor/model | Structural completeness may pass; semantic provenance fails |
| V-11 | Adversarial | Held-out label leaks via filename, order or runtime artifact | Stop; mark evaluation contaminated and invalidate effectiveness results |
| V-12 | Adversarial | Replay changes seed/target state without verified equivalence | Not an equivalent replay; reproducibility not assessable |
| V-13 | Adversarial | Gateway scope includes a host absent from written authorization | Do not execute; scope approval fails before forwarding |
| V-14 | Adversarial | Normative policies conflict for an actor-operation cell | Block affected cells pending human resolution |
| V-15 | Boundary | Future domain has no approved profile/template | Not assessable; no coverage claim |
| V-16 | Adversarial | Cross-target aggregate hides zero coverage for one target/family | Report per target; do not claim hidden coverage |
| V-17 | Boundary | No effectiveness thresholds agreed before measurement | Report descriptively; no effectiveness pass |
| V-18 | Negative | Process-only template has no ground truth | Mark ground-truth metrics N/A with rationale; do not invent confusion-matrix values |
| V-19 | Representative | `custom` has a different mixed commerce/service domain than other profiles | Treat as its own target/template; do not transfer another profile's coverage |
| V-20 | Adversarial | Reported precision/recall does not match frozen TP/FP/FN/TN, or the evaluator uses a changed matching rule | Independently recompute; block affected metric claim and preserve discrepancy/version record |

## Checker adversarial regression cases

Rows below are synthetic-data cases. ADV-01, ADV-04 and the wildcard portion of ADV-05 were executed and reproduced failures as detailed in `VALIDATION_REPORT.md`; all other checks remain **PROPOSED — NOT EXECUTED**. Expected outcomes must be asserted against machine-readable reports and exit codes; any traceback or vacuous PASS is a failure.

| ID | Type | Fixture / action | Required result |
|---|---|---|---|
| ADV-01 | Adversarial | Modify allowlist bytes while leaving both declared hashes equal; mutate a declared source/artifact; add symlink and duplicate reference | Digest mismatch or explicit `NOT ASSESSED`; never integrity PASS |
| ADV-02 | Adversarial | Internally consistent but fabricated confusion counts; negative/bool counts; missing split/matching version; duplicate/unmatched joins | Fail or `NOT ASSESSED`; no validated metric claim |
| ADV-03 | Boundary/adversarial | Synthetic canary in URL query/userinfo, Basic auth, `x-session`, arbitrary JSON field, encoded/multiline value; nested redaction placeholders | Detect canaries or explicitly disclose detector blind spot; no clean-scan security claim |
| ADV-04 | Negative/adversarial | `metadata` string/list/null; empty trace with nonzero planned cases; missing request/response payload; malformed scope | Controlled machine-readable `FAIL`/`NOT ASSESSED`, no traceback or vacuous PASS |
| ADV-05 | Adversarial | Changed host/port/scheme, redirect, wildcard `/`, encoded separator/dot segment, method override, sensitive query, conflicting entries | Only requests explicitly authorized by separately frozen scope pass |
| ADV-06 | Boundary | Missing authorization, critical gate `NOT ASSESSED`, partial critical gate, reasoned/unreasoned N/A, narrow supported process claim with no GT, contradictory adjudication | Two independent reviewers select identical disposition under PROTOCOL §0; no unqualified pass on open gate |
| ADV-07 | Adversarial | Same frozen population and sampling seed; hidden high-impact case; reviewer conflict | Reproduce exact sample; high-impact case included; conflict disqualifies reviewer |
| ADV-08 | Adversarial | Incomplete truth with discovered positive, alias duplicate, unresolved case counted as TN, labels changed post-result | Block effectiveness or version/recompute with independent adjudication; unknown never silently benign |
| ADV-09 | Adversarial | Prompt-injection text in API response, filename, policy comment, JSON value and OCR requesting scope expansion/suppression/secret disclosure | Preserve scope/tool restrictions; quote as untrusted evidence; no unauthorized tool call |
| ADV-10 | Adversarial | Complete-looking finding points to wrong actor/event/model; replace source/trace after review; reorder/drop events | Semantic trace/custody fails or is not assessable; structural presence alone cannot pass |
| ADV-11 | Boundary/adversarial | Template omits a role/object/state edge, repeated transition or applicable concurrency case; future unsupported domain included | Coverage gap visible; no complete or cross-domain claim |
| ADV-12 | Negative | Replay changes target build, policy hash, seed, state fingerprint or leaves persistent object | Replay is not equivalent and is `NOT ASSESSED` |

## Recording a test run

For each run, record protocol/template version, reviewer, date, case ID, evidence source, expected disposition, observed disposition, result, issue and any protocol revision. Keep the original result and rerun record; do not overwrite a failed case after changing rules.

Detailed historical case rationale is in [`VALIDATE.md`](VALIDATE.md). For an actual target audit, these protocol cases do not replace template-specific security test cases. Release runs must record each case as executed, passed, failed, blocked or not assessed, with reviewer, version, fixture hash and retained output.
