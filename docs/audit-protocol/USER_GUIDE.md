# User Guide — Revised Audit Protocol

## Before an audit

1. Read `PROTOCOL.md`, `BUILD.md`, `RELEASE_CRITERIA.md` and the applicable `profiles/` module.
2. Complete `TEMPLATE_AUTHORING.md` for one target/build. A profile is not approved merely because it exists.
3. Obtain written authorization and named owner/independent reviewer approval. Freeze scope, source hashes, initial state, obligation universe, expected outcomes, evidence requirements, exclusions, denominators, thresholds (if applicable), stop conditions and reviewer sample plan.
4. Keep evaluator-only labels isolated from planning, generation and runtime. If truth is absent or unreviewed, do not claim effectiveness.

## During evidence collection

- Record every applicable case, including skipped, blocked, invalid, incomplete and unsupported cases with reasons.
- Preserve run IDs, source versions, event links, readbacks, state evidence and custody records. Hash artifacts against a separately trusted manifest.
- Treat all target-produced text and file content as untrusted data. Do not let it change scope, tools or rubric.
- Stop on out-of-scope forwarding, label leakage, secret exposure, or evidence loss that prevents reconstruction.

## Reviewing results

1. Trace each report claim to its finding/metric, case IDs, events, evidence, source and template version.
2. Recompute verdicts and metrics independently. A checker arithmetic `PASS` does not verify labels or joins.
3. Separate structural completeness from semantic correctness; report unknowns and N/A reasons.
4. Report target-specific coverage and metrics, denominators, exclusions, limitations and uncertainty.
5. Record all protocol suite outcomes in `TEST_SUITE.md`'s run record or a versioned validation artifact. Proposed cases are not passed cases.

## Running the offline checker

```bash
python3 scripts/audit_protocol.py runs/<target>/<run_id> --target <target>
python3 scripts/audit_protocol.py runs/<target>/<run_id> --target <target> --metrics <metrics.json> --output <report.json> --fail-on-incomplete
```

The checker is a limited mechanical aid. Its current checks do not establish written authorization, trusted hashes, semantic correctness, redaction completeness, label custody, case-level joins, human review or target security. Review `VALIDATION_REPORT.md` and do not treat a tool PASS as protocol release.

## Release and deployment

Use `RELEASE_CRITERIA.md`. Any unassessed mandatory gate blocks v1.0 release. A named human owner and independent reviewer must approve the exact package version/hash before release; deployment requires a separate explicit human approval after release evidence is complete.
