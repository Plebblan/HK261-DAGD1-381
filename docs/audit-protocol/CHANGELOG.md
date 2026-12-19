# Changelog

## 0.1.0-draft — 2026-12-16

- Built the initial protocol package after owner approval of BUILD, CHALLENGE and VALIDATE stages.
- Added README, modular metric registry, template authoring rules, conformance suite, limitations and release criteria.
- Added starter profiles for `custom`, crAPI, ShopFlow and TenantDesk; profile presence does not mean template approval.
- Expanded current required profile scope to all four targets per owner direction; future domains require reviewed templates.
- Added protocol validation record: 19/19 manual desk-check dispositions matched after revisions. No live target tests or effectiveness metrics were run.
- Recorded known blockers: independent human review, approved target templates, numeric thresholds/minimum sample sizes and live validation remain outstanding.

## Approval note — 2026-12-16

- Owner approved `0.1.0-draft` as the current baseline and requested a future recheck. No recheck date was specified.
- Approval does not waive formal release gates or authorize effectiveness claims; see `RELEASE_CRITERIA.md`.

## 0.1.1-draft — 2026-12-16

- Owner requested that evaluation metrics be audited as part of audit work.
- Added C-4 to independently verify evaluator custody, matching rules, joins, counts, denominators and rates; added the evaluation calculation agreement metric and report fields.
- Added conformance case V-20. It has not yet been desk-checked and is reserved for the future recheck.

## 0.1.2-draft — 2026-12-16

- Added `PROTOCOL.md`, a single operational procedure connecting authorization, template approval, evidence review, evaluation audit, replay, scoring and reporting.
- Added it as the package entry point for conducting an audit; no new validation result is claimed.

## 0.1.3-draft — 2026-12-16

- Added `scripts/audit_protocol.py`, an offline CLI checking run manifests/artifact paths, trace structure and identities, likely redaction leaks, generated allowlist operation/host matching, and optional evaluator metric arithmetic.
- Added six unit cases and executed the checker on saved `custom` and `tenantdesk` run artifacts. Both had zero machine-check failures and remained `INCOMPLETE` because authorization, evaluator and human-review evidence was not supplied.
- This code checks recorded artifacts; it does not send traffic, independently establish authorization or ground-truth custody, or recompute case-label joins.
# 0.2.0-validation-revision-draft — 2026-12-16

- Accepted all 13 independent-review findings after checking the protocol text and checker implementation.
- Added normative decision/status vocabulary, custody and trusted-hash requirements, redaction limits, reviewer/sampling controls, template obligation coverage, truth-set quality rules, prompt-injection controls, schema/empty-run behavior and authorization-derived scope validation.
- Added `VALIDATION_REPORT.md` with finding rationale, actual test results, ground-truth constraints and release recommendation.
- Added `TRACEABILITY.md`, expanded adversarial suite, and explicit release and deployment gates.
- Ran `python3 -m unittest tests.test_audit_protocol_cli -v`: 6 tests passed. No other adversarial tests or target audits were executed.
- **Release status: draft; v1.0 release blocked.**

## 0.2.1-validation-revision-draft — 2026-12-19

- Owner approved expanding BUILD from audit work/report review to end-to-end correctness of the complete project pipeline, including all registered stages and handoffs.
- Added PIP-1 and a protocol rule that optional/unimplemented stages are recorded explicitly; missing execution evidence blocks an end-to-end pass.
- CHALLENGE C-15 records the current static finding that `crawl` is a stub when enabled and the registered `probe` module is absent. This is a design challenge observation, not a completed validation result.
- Owner confirmed that optional stages must be audited in both enabled and disabled/skip modes; for `crawl`, enabled-path evidence is required even when disabled in a particular run. C-15 records this disposition; end-to-end status remains not assessed.
- No tests or pipeline runs were executed as part of this scope update.

