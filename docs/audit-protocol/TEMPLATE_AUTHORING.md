# Template Authoring and Approval

A template supplies domain-specific checks to the common protocol. A new web domain is unsupported until its template/profile is reviewed, validated and versioned.

## Required template manifest

```yaml
template_id: <stable-id>
template_version: <semver-or-draft-version>
status: draft | approved | retired
domain: <domain description>
targets: [<target ids>]
scope_and_authorization_source: <document and locator>
supported_families: [<only supported families>]
required_inputs: [<spec, model, seed, policy, ...>]
criteria: [<criterion IDs and applicability>]
oracles: [<reviewed decision rules and sources>]
evidence_contract: <schema or required fields and version>
metrics:
  - id: <metric>
    formula: <exact formula>
    unit: <finding, case, flow, etc.>
    numerator: <definition>
    denominator: <definition>
    exclusions: [<explicit exclusions>]
ground_truth: <source, custodian, split design, or none>
test_budget_and_stop_conditions: <limits>
known_limitations: [<known gaps>]
compatibility_and_change_notes: <semantic compatibility>
approvals:
  owner: <name/date>
  independent_reviewer: <name/date>
  approval_evidence: <record>
```

## Approval rules

1. Name each applicable and inapplicable criterion, with a reason.
2. Tie each oracle and expected outcome to reviewed normative sources; observations alone cannot become policy.
3. Define case identity, matching, denominators, exclusions and ground-truth custody before execution.
4. Declare required evidence and how uncertainty is represented.
5. Freeze test budget, target authorization and stop conditions.
6. Obtain owner and independent reviewer approval before results count.
7. Version any semantic change to scope, oracle, evidence, metric or decision rules; rerun affected cases after a change.

## Target profile starting points

See [`profiles/`](profiles/). Those modules identify project sources and open gaps. Their presence in this package is not approval to audit a live target or a claim that the profile is complete.
