# Audit Metrics Registry

**Status:** Draft registry; definitions are available, but no numeric acceptance thresholds or minimum sample sizes have owner approval.

Every audit template must identify applicable metrics and state the unit of analysis, formula, numerator, denominator, exclusions, stratification and data source before results are observed. Report raw counts with every rate. Report target-specific results before any aggregate. When a metric is not applicable, give the reason; when evidence is missing, mark it not evaluated rather than N/A.

| Metric | Formula / reporting rule | Limit |
|---|---|---|
| Precision | TP / (TP + FP) | Report by target, template/family, expectation tag and evidence level. Low counts are unstable. |
| End-to-end recall | TP / (TP + FN); count known but unprobed positives as FN | Depends on ground-truth completeness. |
| Conditional recall | Detected positives / probed known positives | Hides exploration misses; report with end-to-end recall, never alone. |
| False-positive rate | FP / (FP + TN) over declared benign opportunities | Define a TN opportunity; raw request count is not a denominator. |
| Probe coverage | Validly exercised applicable cases / all applicable planned cases | Applicability comes from the approved template; separately count skipped, blocked, invalid, incomplete and unsupported cases. |
| Structural evidence completeness | Findings with all applicable required evidence / findings requiring it | Presence does not prove evidence is true or relevant. |
| Semantic evidence validity | Independently verified claims with traceable, relevant, consistent evidence / claims reviewed | State sample method/size and limits; avoid unsupported extrapolation. |
| RSO decision quality | False allows and false denies separately over resolved allow/deny cases | Keep unresolved conditional rules separate. |
| Flow coverage | Exercised applicable transitions, invariants and required object lineages / declared applicable obligations | Action presence alone is not flow coverage. |
| Replay agreement | Comparable cases with equivalent order and verdict/effect / comparable replay cases | Only meaningful with verified target build and starting state equivalence. |
| Review burden | Needs-review count; reviewer time summarized by median/range and reason | Depends on reviewer and case mix. |
| Requests per true positive | Forwarded requests / confirmed true positives | Always report with safety outcomes; do not optimize at their expense. |
| Protocol case disposition agreement | Cases whose observed protocol disposition matches the prewritten expected disposition / cases walked | For protocol validation only; not detector accuracy or independent validation. |
| Protocol revision count | Number of cases that prompted a protocol clarification | Process history, not a quality score. |
| Evaluation calculation agreement | Reported evaluation metrics independently reproduced from frozen labels, findings, matching rules and denominators / metrics independently recomputed | Must include the exact evaluator version and rounding tolerance; it checks metric calculation, not label correctness. |

## Classification conventions

- `TP`, `FP`, `FN`, and `TN` are joined only by the evaluator against evaluator-only labels and under the selected template's matching rules.
- Report both conditional detector performance and end-to-end performance when ground truth is available.
- Report precision, recall, false-positive rate, coverage, evidence, RSO and flow metrics separately. Do not create a weighted composite score.
- For confidence intervals, state the sampling design and method. If sample size/design do not support a useful interval, report counts and say uncertainty cannot be estimated reliably.
- Until numeric thresholds are approved before measurement, report measured effectiveness descriptively and do not issue an effectiveness pass.

## Audit the evaluation itself

When an audit report uses evaluator metrics, the auditor checks and records the evaluator version, ground-truth custody, split assignment, matching policy, exclusions, case joins, raw TP/FP/FN/TN counts, denominators, formulas and rounding. Independently recompute the metrics from frozen inputs and retain the calculation output. A discrepancy blocks the affected metric claim until explained and corrected; changes to labels or matching rules after results are seen require a new evaluation version and contamination review.
