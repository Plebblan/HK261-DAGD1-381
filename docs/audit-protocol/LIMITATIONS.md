# Limitations

## Protocol validation limits

- The 19/19 protocol case result is a single-reviewer manual desk check. It tests written-rule consistency only and is not independent validation.
- The owner-requested 0.1.1-draft evaluation-integrity amendment and V-20 were added after that desk check; they remain unvalidated until the future recheck.
- The new CLI has been exercised against two existing run directories and six unit cases, but it has not received an independent security review. It checks metric arithmetic from published counts; it does not reconstruct labels, verify label custody or validate semantic policy decisions.
- No live application requests, safety gateway tests, evaluator runs, ground-truth joins or replay comparisons were performed for this package.
- The cases were authored from known project rules and examples. They are not an independent, exhaustive adversarial suite and may not reveal unknown design flaws.

## Target and template limits

- Current target profiles are `custom`, crAPI, ShopFlow and TenantDesk. A profile is a starting point, not an approved audit template.
- The project's proposal originally prioritized ShopFlow and TenantDesk; the owner expanded audit coverage to all current target types. This protocol update does not prove equal maturity or coverage across them.
- crAPI has no `config/crAPI/inventory.yaml` in the current repository. Missing policy inputs remain gaps/unknowns.
- `docs/Contracts/INVENTORY.md` identifies the inventory input contract as draft. Any dependent audit result must disclose that status.
- Target policies and flaw catalogs include draft/unverified material. A catalog scenario is not a verified observation or ground-truth result.
- Future web domains need an approved template and validation before any coverage claim.

## Metric and decision limits

- No numeric precision, recall, false-positive, coverage, sample-size or replay thresholds are approved. Until they are pre-agreed, effectiveness results are descriptive and cannot receive an effectiveness pass.
- Ground truth may be incomplete or app-correlated. Report per target and state what generalization a split supports.
- Evidence completeness is not evidence correctness; structural and semantic review must remain separate.
- The five project flaw families are the current supported boundary. This package does not cover general web security, injection, SSRF, broken authentication, rate/volume abuse, or establish that an application is secure.
- OWASP API Security Top 10 and NIST SP 800-115 are mapping/method guidance only; this package is not a standards compliance audit or certification.
# Current validation limitations (0.2.0 draft)

- Checker weaknesses IR-01, IR-02 and IR-04/05 are reproduced or directly verified. See [`VALIDATION_REPORT.md`](VALIDATION_REPORT.md).
- Artifact integrity is not anchored to a trusted independent manifest; checker PASS is self-consistency only.
- Metric arithmetic uses caller-supplied counts. No frozen case-level label join or opportunity denominator was independently reconstructed.
- Redaction scanning is heuristic and has no demonstrated coverage for arbitrary fields, URLs, alternate schemes or encoded content.
- Written authorization is not an input to the checker; generated allowlist comparison cannot prove authorized scope.
- No prompt-injection runtime suite, reviewer agreement study, deterministic sampling validation, or end-to-end custody test has been executed.
- Current profiles are unapproved. A future domain has no coverage until its template is reviewed and validated.
- Available custom_1 truth metadata identifies 31 disabled planted cases; sample labels are pending human review. These do not demonstrate detector effectiveness.
- Thresholds and minimum sample sizes are not approved. Effectiveness release is blocked.
- Six unit tests and four synthetic vulnerability probes were executed. Most expanded adversarial cases remain proposed; no live target was contacted.
- Human independent review, owner release approval and separate deployment approval are outstanding.

