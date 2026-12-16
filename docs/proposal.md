# Proposal: Scope-Bounded, Evidence-Extensible Stateful Web Security Testing

## 1. Purpose

This proposal fixes the development scope for a tool that helps a security
development team test authorization and business logic in web applications.
The tool is intended for developers and security engineers working with the
application team. It is not a black-box scanner for arbitrary public targets:
the team may provide approved application documents, synthetic accounts,
API specifications, and a local or otherwise explicitly authorized test
environment.

The tool will convert documented application behavior and reviewed security
rules into bounded, repeatable test suites. It will collect structured
evidence, execute tests through a controlled gateway, and report findings
against explicit policy and workflow oracles.

## 2. Lab applications and domain scope

The repository contains several distinct lab targets. They are not one
undifferentiated application:

| Lab application | Domain represented | Representative actors and workflows |
|---|---|---|
| `lab-apps/custom` | A synthetic business API combining commerce and service operations | Customers, support/admin staff, suppliers; orders/refunds, tickets, invoices/payouts, resource browsing |
| `lab-apps/custom_1/shopflow` | Multi-merchant e-commerce back office | Customer, staff, merchant admin; order fulfilment, coupons, refunds |
| `lab-apps/custom_1/tenantdesk` | Multi-tenant helpdesk and document management | Member, agent, admin; ticket lifecycle and document review/publication |
| `lab-apps/crAPI` | Vehicle-owner and microservice API security benchmark | Application-specific users and vehicle/order workflows |

The initial development and evaluation scope is the two explicitly modeled
`custom_1` applications: **ShopFlow (e-commerce)** and **TenantDesk
(helpdesk/document management)**. `custom` and crAPI remain integration or
comparison targets; they do not define additional required product features
for this scope. A schedule/calendar application is not currently present in
the lab inventory, so scheduling behavior is not part of the initial
commitment. A future scheduling target can be added as a new app profile with
its own actors, state model, policy and evidence, without changing the shared
evidence contract.

Each application is modeled independently. Its domain determines which
workflows and security checks make sense; the tool must not force every app
through an identical checklist.

## 3. Intended users, trust boundary, and inputs

The intended users are developers and security engineers authorized to test
the application. They receive enough controlled information to construct
meaningful tests, including where approved:

- OpenAPI or equivalent route and schema documentation;
- application workflow, role, tenant, and object relationship documents;
- synthetic test identities and disposable seeded objects;
- reviewed authorization policies, state transitions, invariants, and
  expected safe outcomes;
- bounded observations from UI use, API traffic, audit logs, and prior test
  runs.

These inputs have different authority. API specifications describe interface
shape, not intended authorization. Traffic and UI observations show what was
observed, not what is allowed. Business and authorization rules become test
oracles only after a responsible reviewer validates them. When sources
conflict, preserve the conflict and request review; do not silently treat
implementation behavior as policy.

Execution is limited to explicitly configured, authorized targets, preferably
isolated local cyber ranges with synthetic accounts and disposable data. A
shared safety gateway applies a fixed upstream, operation allowlist, request
budgets, rate/concurrency limits, approval requirements for mutations, and
redaction. The gateway controls traffic; it is not the authorization oracle.

## 4. Scope of security testing

The common testing core covers stateful authorization and business-logic
checks where the app model supports them:

- **Object access (F1):** owner versus non-owner access and mutation;
- **Function authorization (F2):** role and privilege boundaries;
- **Property authorization (F3 read/write):** response disclosure and
  unauthorized field changes;
- **Tenant isolation (F4):** cross-tenant object and collection access;
- **Workflow/state invariants (F5):** invalid transitions, missing guards,
  duplicate or terminal actions, and prohibited side effects.

Checks are selected per application and operation. The system may omit a
family or individual case when it has no meaningful relationship to the
application's use cases. For example, a role-session-object permutation is
not required for an operation that has no relevant alternate role, session,
object ownership, tenant boundary, or business-state rule. Each omission must
be recorded with a reason so that it is distinguishable from untested
coverage. Unknown rules remain unknown and are not converted into denials or
permissions by inference.

### 4.1 Application-specific initial coverage

**ShopFlow** will cover the modeled customer/staff/merchant-admin hierarchy,
merchant tenant boundaries, order ownership, product and order properties,
and supported order, coupon, and refund transitions. Representative paths
include order fulfilment and refund/coupon behavior.

**TenantDesk** will cover the modeled member/agent/admin hierarchy, tenant and
ownership relationships, ticket and document properties, and ticket lifecycle
and document review/publication transitions.

Other checks—such as general injection scanning, broad protocol fuzzing,
external reconnaissance, or unrestricted autonomous exploitation—are outside
this proposal. The tool's target is modeled authorization and stateful
business-flow behavior, not every web vulnerability class.

## 5. Extensible evidence and business-model construction

Evidence must support both current structured inputs and future documents
describing how an application works. Evidence is an extensible, versioned
record rather than a fixed list of RSO fields. It should preserve provenance
and support app-specific extensions while maintaining a stable common core.

The common record includes, where available:

- application/domain and artifact type;
- actor identity, role, tenant, and session context (never raw credentials);
- operation identity and request/response schema references;
- object type, identifier provenance, owner/tenant relationships, and state;
- workflow step, preconditions, expected and observed effects;
- policy decision and property read/write constraints;
- source document, source location, capture method, timestamp, and version;
- confidence, reviewer status, and links to related evidence;
- run, sequence, seed, model, policy, build, and test-case identifiers.

Human reviewers or an optional LLM-assisted analysis stage may process
application documents to propose business rules, actor roles, authority
relationships, state transitions, and test candidates. Such output is
hypothesis/evidence with source references and confidence, not canonical
policy. A human must validate ambiguous or security-critical interpretations
before they enter the normative model or drive destructive tests. The
evidence schema must permit new document types and domain-specific fields
without discarding unknown fields or breaking existing consumers.

Maintain a distinction between:

1. **Observed evidence:** requests, responses, state snapshots, documents, and
   inferred candidates with provenance.
2. **Normative model:** reviewed policy, business transitions, and invariants
   that determine test verdicts.

Observed success must never automatically authorize an operation or promote
an inferred business rule.

## 6. Deterministic test-suite generation and replay

Given identical declared inputs, the generated suite and its results must be
reproducible. Inputs include the application/build version, API description,
validated model and policy versions, seed/reset snapshot, enabled flaw flags,
generator version, configuration, and explicit random seed. The system will:

1. Canonicalize and hash these inputs and record them in a run manifest.
2. Use stable operation/test identifiers and deterministic ordering; any
   randomized selection must use a recorded seed.
3. Reset mutable targets to a verified seed before each test sequence and
   avoid concurrent mutation of shared state.
4. Resolve object identifiers through recorded producer-consumer provenance
   rather than inventing identifiers during replay.
5. Record redacted requests/responses, state evidence, oracle/model versions,
   and content hashes in run-scoped outputs.
6. Compare replay manifests and outputs to identify environmental drift.

Reproducibility means that unchanged declared inputs, target build, and reset
state produce the same suite definition and equivalent verdicts/effects.
Volatile values such as timestamps or generated runtime IDs may differ only
where explicitly normalized; original values and their mappings remain in
evidence. If an input or target state changes, the run must be identified as a
different experiment rather than presented as a replay of the same test.

## 7. Deliverables

The proposed work will deliver:

1. A per-application scope profile declaring domain, actors, relevant test
   families, and justified exclusions.
2. A versioned extensible evidence contract and provenance rules.
3. Reviewed app models for ShopFlow and TenantDesk covering operations,
   actors, object/tenant relationships, policies, workflows, and invariants.
4. Deterministic test-suite generation and replay against the local lab targets.
5. A bounded safety gateway and normalized evidence/report output.
6. Evaluation against the lab's planted and benign cases, with results tied
   to frozen input/model versions.

## 8. Acceptance criteria

The initial scope is complete when:

- ShopFlow and TenantDesk have separately documented application profiles
  and explicitly selected applicable checks;
- excluded or unsupported checks are visible with reasons;
- generated cases trace to reviewed rules or clearly labeled candidates;
- evidence links actor, session, object, operation, state, source, and run
  context when those dimensions apply;
- app documents can be added as new evidence with provenance without
  changing the common contract;
- mutation tests execute only against configured authorized targets through
  the safety gateway;
- repeated runs from the same manifest and reset state regenerate the same
  ordered suite and equivalent outcomes;
- findings can be reproduced from the saved manifest, evidence, and model
  versions.

## 9. Explicit non-goals and extension path

The initial release does not promise support for every website category,
automatic discovery of authoritative business policy, arbitrary public-target
testing, or a general-purpose vulnerability scanner. It does not require all
OWASP/API test families to run against every application.

Adding a domain such as scheduling requires a new application profile with its
actors (for example, organizer, invitee, and administrator), resources,
authority rules, lifecycle, relevant test families, and seeds. The common
evidence and execution contracts remain reusable; domain-specific logic stays
in the profile and reviewed model.

## 10. Repository alignment

This proposal reflects the current lab inventory and modeled artifacts under
`lab-apps/custom_1/cyber-range/`, including the ShopFlow and TenantDesk
workflows, policies, state graphs, seeds, and ground truth. It also aligns
with the project's stateful testing principles in
`docs/stateful_api_testing_plan.md`: OpenAPI and observations provide
structure, while reviewed policy and business state define correctness.
