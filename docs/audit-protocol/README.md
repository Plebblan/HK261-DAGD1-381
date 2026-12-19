# Audit Protocol Package

**Package version:** `0.2.0-validation-revision-draft`  
**State:** Draft validation revision. Six existing checker unit tests passed, while four synthetic probes reproduced checker failures. V-20, case-level evaluator joins and most adversarial tests remain unvalidated. No profile is an approved template; formal release and effectiveness claims remain subject to [`RELEASE_CRITERIA.md`](RELEASE_CRITERIA.md).

This package audits **end-to-end correctness of the project pipeline**, its stage handoffs, and resulting audit work and reports. It covers all registered stages, including optional and currently unimplemented stages. Static inspection is distinct from execution evidence; an unimplemented or unexecuted required stage is `NOT ASSESSED` and blocks an end-to-end pass. Target-specific requirements come from versioned templates. Current profiles are not approved templates, and future domains require review and validation.

## Package map

| File | Purpose |
|---|---|
| [`PROTOCOL.md`](PROTOCOL.md) | Single step-by-step procedure for conducting an audit |
| [`../../scripts/audit_protocol.py`](../../scripts/audit_protocol.py) | Offline executable checker for a run directory and optional evaluator metrics |
| [`../../tests/test_audit_protocol_cli.py`](../../tests/test_audit_protocol_cli.py) | Unit checks for checker dispositions |
| [`BUILD.md`](BUILD.md) | Core scope, requirements, workflow, scoring, reporting form and metric registry |
| [`CHALLENGE.md`](CHALLENGE.md) | Design challenge record, risk analysis and adversarial cases |
| [`VALIDATE.md`](VALIDATE.md) | Desk-check method and actual protocol walkthrough results |
| [`TEST_SUITE.md`](TEST_SUITE.md) | Reusable case list and expected protocol dispositions |
| [`METRICS.md`](METRICS.md) | Metric definitions, evaluator-integrity checks, denominators, limitations and reporting requirements |
| [`TEMPLATE_AUTHORING.md`](TEMPLATE_AUTHORING.md) | Requirements for creating/versioning future domain templates |
| [`profiles/`](profiles/) | Current target profile modules; each is a starting profile, not an approved audit template |
| [`LIMITATIONS.md`](LIMITATIONS.md) | Known limits on protocol and claims |
| [`RELEASE_CRITERIA.md`](RELEASE_CRITERIA.md) | Explicit gates for protocol release and for claims based on an audit |
| [`CHANGELOG.md`](CHANGELOG.md) | Package history |

## Current target profiles

The package includes profile modules for `custom`, crAPI, ShopFlow and TenantDesk. The proposal's original implementation boundary prioritized ShopFlow and TenantDesk; the owner expanded the required audit scope to all current target types. Each profile must be assessed independently. The profile pages identify missing or draft artifacts. No target profile is yet declared production-ready for an effectiveness claim.

## How to use this package

1. Read BUILD and select the applicable target profile.
2. Complete and approve its template manifest using TEMPLATE_AUTHORING.md before an audit.
3. Freeze authorization, target/build/state, metrics and sample plan before collecting results.
4. Execute the approved template workflow, record all applicable and excluded cases, and retain the evidence packet.
5. Use TEST_SUITE.md for protocol conformance checks; record the run-specific outcomes in the audit report.
6. Report metrics using METRICS.md and apply RELEASE_CRITERIA.md. Do not claim effectiveness pass while required thresholds or target templates are unapproved.

Run the offline artifact checker with:

```bash
python3 scripts/audit_protocol.py runs/<target>/<run_id> --target <target>
```

To also check arithmetic and scope metadata in a metrics JSON:

```bash
python3 scripts/audit_protocol.py runs/<target>/<run_id> \
  --target <target> --metrics runs/evaluation/metrics.json \
  --output runs/evaluation/audit-report.json
```

The command makes no network requests. `FAIL` means a machine-checkable invariant failed; `INCOMPLETE` means one or more checks require human records or inputs not supplied; `PASS` means all checks this invocation could evaluate passed. It does not certify target security or independently reconstruct ground-truth joins.

## Standards and source authority

Project-specific behavior follows the frozen taxonomy and output contracts referenced in BUILD. OWASP API Security Top 10 2023 and NIST SP 800-115 are guidance/mapping references; this package does not claim conformance or certification against either. See BUILD §3 for direct source links.

## Validation status

The recorded result is a single-reviewer manual desk check: 19 of 19 protocol cases produced the expected disposition after revisions. No live target, gateway, evaluator, or ground-truth validation was run. This result validates clarity/consistency of the written decision rules only; it is not evidence of detector effectiveness.
# Validation revision entry points

- Core procedure: [`PROTOCOL.md`](PROTOCOL.md)
- User steps and checker limitations: [`USER_GUIDE.md`](USER_GUIDE.md)
- Finding verification and executed test record: [`VALIDATION_REPORT.md`](VALIDATION_REPORT.md)
- Requirements-to-tests matrix: [`TRACEABILITY.md`](TRACEABILITY.md)
- Suite including proposed adversarial cases: [`TEST_SUITE.md`](TEST_SUITE.md)
- Release and separate deployment gates: [`RELEASE_CRITERIA.md`](RELEASE_CRITERIA.md)

Current release recommendation is **FAIL for v1.0**. Do not interpret this validation package or checker PASS as deployment approval.

