# Class Diagram

This diagram summarizes the domain records and component classes of the system, using the contracts in `docs/Contracts/`, taxonomy in `docs/Taxonomy/families.yaml`, and stage/design semantics in `docs/Workflows/` (decisions up to DR50). It is a module level view: function-only modules (such as analyzers, the gateway engine, and export helpers) are represented as packages or as one box per module rather than invented classes.

Solid associations show data ownership or collaboration. Dashed dependencies show pipeline/design flow. **Scaffold** marks types whose main operation is still a `NotImplementedError` stub. A contract entity does not imply a dedicated Python dataclass: `Finding` is stored as a contract dictionary.

```mermaid
classDiagram
direction LR

namespace Inputs {
  class NormalizedSpec {
    +source
    +openapi
    +operations: NormalizedOperation[]
  }
  class NormalizedOperation {
    +operation_id
    +method
    +route_template
    +parameters
    +request_body
    +response_schemas
  }
  class Inventory {
    +target_id
    +hosts: attribution only, not scope
    +actors: ActorConfig[]
    +seed_objects
    +auth: AuthBlock
    +resources
    +business_rules
    +resolve_actor()
  }
  class ActorConfig {
    +label
    +role
    +tenant
    +identifiers
    +login_operation: optional
    +sessions: SessionRef[]
  }
  class SessionRef {
    +session_id
    +password: literal, lab only
    +token: literal, lab only
    +credential: env | dotenv | login_flow
  }
  class AuthBlock {
    +login_operation
    +body: placeholders only
    +token_from
    +inject
    +refresh_operation
    +refresh_interval_s
  }
  class AnalyzerArtifacts {
    operations
    fields
    dependencies
    flows
    resources
    traces
  }
}

namespace Session_DR47 {
  class SessionManager {
    +acquire(actor, session) Credential
    +inject(request, credential)
    +refresh(actor)
    +liveness(actor) bool
  }
  class Credential {
    <<memory only>>
    +token
    +expires_at
  }
}

namespace Model {
  class ModelVN {
    +version
    +actors
    +resources
    +access_policy
    +allowed_field_set
    +state_model
    +conflicts
    +hashes
  }
  class ModelElement {
    +value
    +source
    +status: LifecycleStatus
    +support
    +evidence
  }
  class OwnershipRule {
    +resource
    +owner_field
    +tenant_field
    +tier: EvidenceTier
    +visible_to
  }
  class ObservedStateGraph {
    +nodes: StateNode
    +edges: StateEdge
    +add_node() scaffold
    +add_edge() scaffold
    +to_dict() scaffold
  }
  class StateNode {
    +resource_type
    +state_value
  }
  class StateEdge {
    +from_state
    +to_state
    +operation_id
    +status: LifecycleStatus
  }
  class EvidenceTier {
    <<enumeration>>
    STRONG
    MEDIUM
    WEAK
  }
  class LifecycleStatus {
    <<enumeration>>
    INFERRED
    PROBED
    HUMAN_CONFIRMED
    REJECTED
  }
}

namespace Testing {
  class ObjectRegistry {
    +record(entry)
    +update_state(object_id, state, event_id)
  }
  class RegistryEntry {
    +object_id
    +resource
    +creator_actor
    +creator_session
    +tenant
    +state
    +producing_event_id
    +sequence_id
  }
  class ProbeSequence {
    +sequence_id
    +probe_template
    +steps: ProbeStep[]
  }
  class ProbeStep {
    +step_idx
    +step_role
    +actor
    +case: ProbeCase
  }
  class ProbeCase {
    +probe_id
    +family: F1-F5
    +operation_id
    +actor
    +method
    +path
    +target_object_id
  }
  class OracleVerdict {
    +finding_id
    +family: F1-F5
    +verdict
    +reason_code
    +evidence_level: E0-E3
    +finding_class
  }
}

namespace Transport {
  class GatewayRequest {
    +method
    +host
    +path
    +actor
    +origin
    +run_id
  }
  class VerdictRecord {
    +action
    +reason
    +allowlist_rule
    +metadata
  }
  class StepContext {
    +run_id
    +actor
    +session_id
    +sequence_id
    +step_idx
    +step_role
    +model_version
  }
  class AdmissionToken {
    +token_id
    +event_id
    +verdict
  }
  class ClientResponse {
    +status
    +headers
    +body
    +gateway_verdict
    +event_id
  }
  class GatewayClient {
    +request()
  }
}

namespace PersistenceAndContracts {
  class Run {
    +run_id
    +target
    +seed_id
    +isolation_mode
    +model_version
    +status
  }
  class Event {
    +event_id
    +run_id
    +origin
    +sequence_id
    +step_role
    +operation_id
    +gateway_verdict
    +status
    +evidence_hashes
  }
  class Finding {
    <<contract record>>
    +finding_id
    +finding_class
    +family
    +subtype
    +verdict
    +expectation
    +target
    +evidence_common
    +evidence_family
  }
  class FindingEvidence {
    <<table>>
    +finding_id
    +event_id
    +role
  }
  class ModelVersionRow {
    <<table>>
    +run_id
    +version
    +sha256
    +reason
  }
  class Store {
    +append_event()
    +put_finding()
    +finish_run()
    +get_events()
  }
  class StoreWriter {
    +write_event()
    +write_response()
    +flush()
    +health()
  }
  class RunManifest {
    <<export contract>>
    +run_id
    +target
    +status
    +seed_id
    +model_version
    +counts
    +control_summary
  }
}

namespace Report {
  class ReviewEntry {
    +entry_id
    +kind
    +key
    +element
    +evidence
    +proposed
    +decision
    +decided_by
    +decided_at
  }
  class ReplayFile {
    +finding_id
    +steps: step_role, action_id
    +variables
    +credential placeholders
  }
}

namespace Orchestration {
  class RunContext {
    +run_id
    +target_id
    +config
    +store
    +writer
    +client
    +control
    +isolation_mode
  }
  class StageResult {
    +stage
    +status
    +outputs
    +metrics
    +errors
  }
  class PipelineRunner {
    +select()
    +run()
  }
  class RunControl {
    +snapshot()
    +push(signal)
    +summary()
  }
  class ControlPort {
    <<protocol>>
    +snapshot()
    +push(signal)
  }
  class ControlState {
    +level
    +rate
    +stopped
    +hold_until
  }
  class Signal {
    +source
    +kind
    +reason
    +stage
  }
}

note for EvidenceTier "MEDIUM kept in the frozen enum, never emitted (Q-87)"
note for LifecycleStatus "PROBED kept in the frozen enum, never emitted (Q-88)"

NormalizedSpec "1" *-- "0..*" NormalizedOperation
Inventory "1" *-- "0..*" ActorConfig
ActorConfig "1" *-- "0..*" SessionRef
Inventory "1" *-- "0..1" AuthBlock
SessionManager ..> AuthBlock : login and refresh
SessionManager ..> SessionRef : resolves credential
SessionManager ..> Credential : holds
SessionManager --> GatewayClient : auth requests

ModelVN ..> Inventory : inventory wins
ModelVN ..> AnalyzerArtifacts
ModelVN *-- OwnershipRule
ModelVN ..> ModelElement : every element is
ModelElement --> LifecycleStatus
OwnershipRule --> EvidenceTier
ObservedStateGraph "1" *-- "0..*" StateNode
ObservedStateGraph "1" *-- "0..*" StateEdge
StateEdge --> LifecycleStatus

ObjectRegistry "1" *-- "0..*" RegistryEntry
ProbeSequence *-- ProbeStep
ProbeStep --> ProbeCase
ProbeSequence ..> ModelVN : reads frozen
ProbeSequence ..> ObjectRegistry
OracleVerdict ..> ModelVN
OracleVerdict ..> Event
OracleVerdict ..> Finding

GatewayClient ..> StepContext
GatewayClient ..> GatewayRequest
GatewayClient ..> AdmissionToken
GatewayClient ..> ClientResponse
GatewayClient ..> VerdictRecord
GatewayClient ..> StoreWriter
GatewayClient ..> ControlPort

Store "1" o-- "0..*" Run
Store "1" o-- "0..*" Event
Store "1" o-- "0..*" Finding
Store "1" o-- "0..*" FindingEvidence
Store "1" o-- "0..*" ModelVersionRow
Store ..> RunManifest : exports
StoreWriter --> Store
StoreWriter ..> ControlPort : backpressure signals
Event "0..*" --> "1" Run
Finding "0..*" --> "1" Event : judged event
Finding "0..*" --> "1" Run
FindingEvidence --> Finding
FindingEvidence --> Event : cited event

ReplayFile ..> Finding : violation or needs_review
ReviewEntry ..> ModelElement
ReviewEntry ..> Finding

PipelineRunner "1" *-- "1" RunContext
PipelineRunner "1" *-- "1" RunControl
RunContext --> Store
RunContext --> StoreWriter
RunContext --> GatewayClient
RunContext --> ControlPort
PipelineRunner ..> StageResult
RunControl ..|> ControlPort
RunControl "1" *-- "1" ControlState
RunControl ..> Signal : receives
GatewayClient ..> Signal : pushes
```

## Contract and taxonomy notes

- `Run`, `Event`, and `Finding` are the principal persisted/exported entities. A `Finding` refers to its judged `Event` and `Run`; its family is exactly one of F1–F5, with F3 subtype `R` (read) or `W` (write). Verdicts are `violation`, `safe`, or `needs_review`; evidence levels are E0–E3. In the store, findings are a typed table and `finding_evidence` links each finding to the events it cites, with their role (Q-97).
- `Finding` is a JSON-compatible mapping validated and exported by `src/store/contracts.py`, rather than a declared source class. `RunManifest` is constructed during export from stored run, event, and finding records.
- `ModelVN` is the type-level model frozen at S6 for oracle use (`artifacts/model/model_v1.json` plus a `model_versions` row, Q-91). Runtime object instances live in the run-scoped `ObjectRegistry`; they are evidence, not model (principle 3). Every model element carries source, status and support; inventory beats every inferred source and the disagreement is listed in `conflicts` (Q-90).
- Ownership tiers emitted are `strong` and `weak` only; `medium` and `probed` stay in the frozen 1.x enums (DR41) and are never produced (Q-87, Q-88).
- The inventory holds actors, their sessions (exactly one of a literal `password` or `token`, lab only, or a credential reference; DR51) and the `auth` block (Q-78); the session module turns them into memory-only credentials. Literal values are masked by value in every redaction call, and only `Inventory.redacted_view()` may be hashed or shown to a model. Config holds run settings only; `hosts` are not scope.
- The gateway checks request scope and allowlist only (DR44). Destructiveness and the per-stage send sets are resolved before sending by the send policy (or the crawler unsafe-method guard).
- `ReviewEntry` (Q-95) and `ReplayFile` (Q-94) are S9 outputs. Applying review rulings to a later model (Q-92) and automatic replay through `client` (Q-93) are pending until the full pipeline is built.

## Planning pipeline (S4–S9): implementation tracker

This part follows the request path of the testing stages: plant (S4), infer and classify (S5), assemble and freeze the model (S6), plan and send probes (S7), judge them (S8) and report (S9), with the two shared modules they all use (session and synth). Every class carries its status as an annotation, and the table below repeats it with the file to look at:

- `<<done>>`: implemented and tested in `src/`.
- `<<update>>`: implemented, but the docs have changed since; the table says what to change (none at the moment).
- `<<stub>>`: the type exists in `src/`, but its main operation raises `NotImplementedError` (same meaning as **Scaffold** above).
- `<<not started>>`: defined by the docs only, with no code yet. Names follow the interface sketches of in-depth §5.5, §9 and §10.

Send decisions are made on the planner side, before `GatewayClient` (DR44): every traffic stage asks `SendPolicy` (or the crawler's `UnsafeGuard`) first, and the gateway checks only scope and the allowlist.

```mermaid
classDiagram
direction LR

namespace Shared {
  class SendPolicy {
    <<done>>
    +STAGE_TAGS: plant, classify, probe, auth
    +effective_destructiveness(learned, producer) EffectiveTag
    +may_send(method, tag, stage, operation_id, auth_operations, same_sequence_object) SendDecision
  }
  class EffectiveTag {
    <<done>>
    +tag
    +source: learned | producer | none
    +conflict
  }
  class SendDecision {
    <<done>>
    +allowed
    +reason
    +tag
  }
  class UnsafeGuard {
    <<done>>
    +crawler_may_send(method, path, crawler) GuardDecision
  }
  class Synth {
    <<not started>>
    +fill_body(op, actor, har_template, schema, earlier_responses, run_tag) RequestDraft
    +fill_params(op, actor, registry)
    +nonexistent_id(type, sample_ids)
  }
  class SessionManager_ {
    <<not started>>
    +acquire(actor, session) Credential
    +inject(request, credential)
    +liveness(actor)
    +ready_check(stage)
  }
}

namespace S4_Plant {
  class PlantingStage {
    <<stub>>
    +stage_plant(ctx) StageResult
  }
  class PlantTarget {
    <<done>>
    +resource
    +create_op
    +parent
    +parent_param
    +chain
    +source: har_template | prefix_chain
  }
  class SeedPlanter {
    <<stub>>
    +select_targets(operations, resources, deps, flows, fields, inventory) PlantTarget[]
    +plant(target, actor, session, ctx) PlantAttempt
    +tenant_requirement_check(target, tenantless_actor, ctx) TenantCheck
  }
  class CreatedObject {
    <<done>>
    +resource
    +object_id
    +creator_actor
    +creator_session
    +run_tag
    +created_hashes
    +reply_hashes
    +parent
    +parent_ids
  }
  class CreateRecipe {
    <<not started>>
    +resource
    +create_op
    +chain
    +body_template
    +filled_from
    +proven_by
  }
  class Unplanted {
    <<not started>>
    +operation_id
    +resource
    +reason: incl. not_observable
    +evidence
  }
  class PlantingResult {
    <<done>>
    +planted: PlantedObject[]
    +unplanted_operations
    +errors
  }
}

namespace S5_InferClassify {
  class InferStage {
    <<stub>>
    +stage_infer(ctx) StageResult
  }
  class BindingObservation {
    <<done>>
    +resource
    +object_id
    +creator_actor
    +creator_session
    +owner_field
    +owner_value_hash
    +tenant_field
    +instance_tenant
    +readback_event_ids
    +parent
    +parent_ids
  }
  class HeldBack {
    <<done>>
    +operation_id
    +method
    +route
    +reason
  }
  class UnknownOpClassifier {
    <<not started>>
    +order(operations, declared, suspected)
    +classify_on_sacrificial(op, recipe, actor, ctx) Classification
  }
  class Volatility {
    <<done>>
    +compare_reads(first, second, stable) ReadComparison
    +list_effect(before, after, own, ignored, stable) tag
  }
  class Footprints {
    <<stub>>
    +normalized_hash(payload, version)
    +snapshot(obj, actor, ctx) ReadSnapshot
    +compute_footprint(op, before, after, mask) EffectFootprint
  }
  class EffectFootprint {
    <<done>>
    +operation_id
    +before_hash
    +after_hash
    +changed_paths
  }
  class Tagging {
    <<stub>>
    +tag_from_footprint(op, fp, liveness, state_vars) TagDecision
    +write_overlay(decisions, previous) TagOverlay
  }
  class DestructivenessTag {
    <<enumeration>>
    READ
    CREATE
    MUTATE
    ADVANCE
    TERMINAL_PLANTED
    SESSION_AFFECTING
    TERMINAL
    UNKNOWN
  }
  class TagOverlay {
    <<not started>>
    +version
    +tags_hash
    +tags: operation_id to tag
    +conflicts
  }
  class ProjectionObservation {
    <<not started>>
    +list_op
    +resource
    +viewer
    +visible
    +fields
  }
  class StateObservation {
    <<not started>>
    +resource
    +state_var
    +from_state
    +to_state
    +operation_id
    +object_pair: two sessions
  }
}

namespace S6_AssembleFreeze {
  class AssembleStage {
    <<stub>>
    +stage_assemble_freeze(ctx) StageResult
  }
  class ModelAssembler {
    <<not started>>
    +build_actors(inventory, identity_reads)
    +build_resources(resources_json, resource_feedback, inventory)
    +build_permissions(...)
    +build_bindings(...)
    +build_field_sets(inventory, crawler_trace, openapi)
    +build_state_model(inventory, traces_json, state_observations)
    +assemble(inputs) ModelDraft
  }
  class ModelVN_ {
    <<not started>>
    +version
    +actors
    +resources
    +access_policy: AccessPolicy
    +allowed_field_set: AllowedFieldSet
    +state_model: StateModel
    +conflicts
    +normalization_version
    +tags_hash
    +allowlist_hash
    +hints_hash
    +inventory_hash
  }
  class ModelElement_ {
    <<not started>>
    +value
    +source
    +status: inferred | human_confirmed | rejected
    +support: objects, sessions, actors
    +evidence: event ids
  }
  class AccessPolicy {
    <<not started>>
    +operation_permissions
    +object_bindings
    +public_projection
    +ownership_rules: tier strong | weak
    +safe_status_overrides
  }
  class AllowedFieldSet {
    <<not started>>
    +entries: operation, actor context, R or W
    +allowed_field_source
    +sensitive_patterns
  }
  class StateModel {
    <<not started>>
    +state_variables
    +observed_edges
    +state_rules
    +mined_constraints: MinedConstraint[]
  }
  class MinedConstraint {
    <<not started>>
    +kind: allowed_from | precedes | single_use | final
    +support
    +status
    +runtime_counterexample
  }
  class Freeze {
    <<stub>>
    +freeze(draft, run) FrozenModel
    +load_frozen_model(store, version)
  }
  class RSOModel {
    <<stub>>
    +version
    +objects: TrackedObject
    +frozen
  }
}

namespace S7_PlanProbe {
  class ProbeStage {
    <<stub>>
    +stage_probe(ctx) StageResult
  }
  class ProbeIntent {
    <<not started>>
    +template
    +family_hypothesis
    +operation_id
    +resource
    +owner_actor
    +test_actor
    +field
    +edge
  }
  class ProbePlanner {
    <<not started>>
    +enumerate_intents(model, recipes, inventory, f3_candidates) ProbeIntent[]
    +order(intents)
  }
  class ProbeTemplates {
    <<stub>>
    +instantiate(intent, recipe, model) ProbeSequence
  }
  class ProbeSequence_ {
    <<not started>>
    +sequence_id
    +probe_template
    +steps: ProbeStep[]
  }
  class ProbeStep_ {
    <<not started>>
    +step_idx
    +step_role: prefix | baseline | readback | attack | nonexistent_id
    +actor
    +case: ProbeCase
  }
  class ProbeCase_ {
    <<done>>
    +probe_id
    +family
    +operation_id
    +actor
    +method
    +path
    +target_object_id
  }
  class ExpectationLint {
    <<not started>>
    +lint(intent, model) LintResult
  }
  class SequenceRunner {
    <<not started>>
    +run_sequence(seq, ctx, registry) SequenceOutcome
  }
  class ObjectRegistry_ {
    <<not started>>
    +record(entry)
    +update_state(object_id, state, event_id)
  }
}

namespace S8_Oracle {
  class OracleStage {
    <<stub>>
    +stage_oracle(ctx) StageResult
  }
  class OracleEvaluator {
    <<stub>>
    +judgeable(events, run)
    +load_context(attack, store, registry, artifacts) SequenceContext
  }
  class SequenceContext {
    <<not started>>
    +attack
    +baseline
    +readback_before
    +readback_after
    +nonexistent
    +registry
    +masks
    +lint
    +identity_changed
  }
  class D7Classifier {
    <<not started>>
    +classify(ctx, model) FamilyDecision
  }
  class ExpectationLookup {
    <<not started>>
    +lookup(decision, ctx, model) Expectation
  }
  class EffectEvidence {
    <<not started>>
    +assess(ctx, decision, model) Effect
  }
  class Combine {
    <<not started>>
    +verdict(effect, expectation, ctx) VerdictDecision
    +secondary(ctx, effect, decision)
  }
  class FindingBuilder {
    <<not started>>
    +build(ctx, decision, expectation, effect, verdict, run, model) Finding
  }
  class OracleVerdict_ {
    <<done>>
    +finding_id
    +family
    +verdict
    +reason_code
    +evidence_level
    +finding_class
  }
}

namespace S9_Report {
  class ReportStage {
    <<stub>>
    +stage_report(ctx) StageResult
  }
  class ReviewQueueWriter {
    <<stub>>
    +write_review_queue(entries)
    +read_stored_decisions()
  }
  class ReplayWriter {
    <<not started>>
    +write(finding, sequence, recipes) ReplayFile
  }
}

SendPolicy ..> EffectiveTag
SendPolicy ..> SendDecision
SendPolicy ..> TagOverlay : learned tags
SessionManager_ ..> SendPolicy : stage auth
PlantingStage ..> SendPolicy : asks before send
InferStage ..> SendPolicy : asks before send
ProbeStage ..> SendPolicy : asks before send
PlantingStage ..> SessionManager_ : ready check
InferStage ..> SessionManager_ : ready check, liveness
ProbeStage ..> SessionManager_ : ready check, liveness

PlantingStage --> SeedPlanter
SeedPlanter ..> PlantTarget
SeedPlanter --> Synth : fill_body
SeedPlanter ..> CreatedObject : created.jsonl
SeedPlanter ..> CreateRecipe : recipes.json
SeedPlanter ..> Unplanted : unplanted.json
SeedPlanter ..> PlantingResult

InferStage --> UnknownOpClassifier
InferStage --> Volatility
InferStage ..> CreatedObject : reads back
InferStage ..> BindingObservation : planted.jsonl
InferStage ..> HeldBack : infer_report.json
InferStage --> Footprints
UnknownOpClassifier ..> CreateRecipe : sacrificial objects
UnknownOpClassifier --> Synth
UnknownOpClassifier --> Tagging
Footprints ..> EffectFootprint
Tagging ..> DestructivenessTag
Tagging ..> TagOverlay : writes tags.json
InferStage ..> ProjectionObservation : projections.jsonl
InferStage ..> StateObservation : state_observations.jsonl

AssembleStage --> ModelAssembler
ModelAssembler ..> BindingObservation
ModelAssembler ..> ProjectionObservation
ModelAssembler ..> StateObservation
ModelAssembler ..> ModelVN_ : builds
ModelVN_ *-- AccessPolicy
ModelVN_ *-- AllowedFieldSet
ModelVN_ *-- StateModel
StateModel *-- MinedConstraint
AccessPolicy ..> ModelElement_ : cells are
AssembleStage --> Freeze
Freeze ..> ModelVN_ : model_v1.json
Freeze ..> RSOModel : current record, to be replaced by ModelVN

ProbeStage --> ProbePlanner
ProbePlanner ..> ProbeIntent
ProbePlanner ..> ModelVN_ : reads frozen
ProbePlanner --> ProbeTemplates
ProbeTemplates ..> ProbeSequence_ : instantiates
ProbeSequence_ *-- ProbeStep_
ProbeStep_ --> ProbeCase_
ProbeStage --> ExpectationLint
ProbeStage --> SequenceRunner
SequenceRunner --> Synth : nonexistent_id
SequenceRunner --> ObjectRegistry_ : writes

OracleStage --> OracleEvaluator
OracleEvaluator ..> SequenceContext
OracleEvaluator --> D7Classifier
OracleEvaluator --> ExpectationLookup
OracleEvaluator --> EffectEvidence
OracleEvaluator --> Combine
OracleEvaluator --> FindingBuilder
SequenceContext ..> ObjectRegistry_ : reads
OracleEvaluator ..> ModelVN_ : reads frozen
FindingBuilder ..> OracleVerdict_ : overlaps, see note 2

ReportStage --> ReviewQueueWriter
ReportStage --> ReplayWriter
ReviewQueueWriter ..> ModelAssembler : S6 review entries
ReplayWriter ..> SequenceRunner : sequences.jsonl
```

Names ending in `_` (`SessionManager_`, `ModelVN_`, `ModelElement_`, `ProbeSequence_`, `ProbeStep_`, `ProbeCase_`, `ObjectRegistry_`, `OracleVerdict_`) are the same classes as in the diagram above, repeated here so this diagram reads on its own. Function-only modules (`send_policy.py`, `synth/`, `footprints.py`, `tagging.py`, `versioning.py`, `templates.py`, `unsafe_guard.py`, `review_queue.py`) are drawn as one box per module.

### Progress table

| Stage | Class | Status | Where | Defined in |
|---|---|---|---|---|
| all traffic stages | `SendPolicy`, `EffectiveTag`, `SendDecision` | done: fixed sets incl. `terminal_planted` in `probe` (sent only with `same_sequence_object=True`, Q-83) and stage `auth` (only the inventory's login and refresh operations, DR47) | `src/inference/send_policy.py` | in-depth §10.0, DR44, Q-71, Q-83 |
| all traffic stages | no-target GET rule (`excluded_operations`, `classification.safe_gets`) | not started | `src/inference/send_policy.py` | in-depth §10.0, Q-77 |
| S1b | `UnsafeGuard` | done | `src/capture/unsafe_guard.py` | DR37, in-depth §10.5 |
| L2 | `Inventory`, `ActorConfig`, `SessionConfig`, `AuthConfig` | done for `sessions[]` (literal `password`/`token` or a reference, DR51; deprecated `credential_source` read as one session), `redacted_view()`, value-based redaction, and the `auth` block, with `auth_operations()` for the send policy; plus the full 1.0.0 contract: schema validation, `schema_version`/`target_id`, `{base_url}` hosts, closed `roles`/`tenants` registries, `resources`, `business_rules` (`src/inventory/rules.py`), `x-*` kept, `inventory_hash`/`hints_hash`, `resolve_against_spec` for operation refs and `paths` globs | `src/inventory/loader.py` | INVENTORY.md, Q-78 |
| shared | `SessionManager` (`acquire`, `inject`, `refresh`, `liveness`, ready check) | not started | `src/session/` | in-depth §5.5, DR47, Q-78 to Q-81 |
| shared | `Synth` (`fill_body`, `fill_params`, `nonexistent_id`) | not started | `src/synth/` | in-depth §10.0, Q-75 |
| S4 | `PlantingStage` | stub | `src/pipeline/stages.py` | workflow §S4 |
| S4 | `SeedPlanter` | stub | `src/planting/planter.py` | in-depth §10.1 |
| S4 | `PlantTarget`, `CreatedObject`, create recipes and `unplanted` | done; the only chain is parent then child, Q-107 (`CreateRecipe` and `Unplanted` are plain records) | `src/planting/targets.py`, `src/planting/stage.py` | in-depth §10.1 |
| S5 | `BindingObservation`, `Volatility`, `HeldBack` | done | `src/inference/confirm.py`, `volatility.py`, `held_back.py` | in-depth §10.2, Q-105 |
| S4 | `PlantingResult`, `PlantedObject` | done (records); `PlantedObject` is replaced by `BindingObservation` in the docs | `src/planting/planter.py` | workflow §S4 |
| S5 | `InferStage` | stub | `src/pipeline/stages.py` | workflow §S5 |
| S5 | `UnknownOpClassifier` | not started | — | in-depth §10.2, DR21 |
| S5 | `Footprints` (`normalized_hash`, `compute_footprint`; add `snapshot`) | stub | `src/inference/footprints.py` | DR25, DR26 |
| S5 | `EffectFootprint` | done (record) | `src/inference/footprints.py` | DR25 |
| S5 | `Tagging` | stub | `src/inference/tagging.py` | in-depth §10.2 |
| S5 | `DestructivenessTag` | done: `TERMINAL_PLANTED` added; members in Q-84 order (read < create < mutate < advance < terminal_planted < session_affecting < terminal) | `src/inference/tagging.py` | Q-83, Q-84 |
| S5 | `TagOverlay` (`tags.json`), `ProjectionObservation`, `StateObservation` (two sacrificial objects, Q-88) | not started | — | in-depth §10.2 |
| S6 | `AssembleStage` | stub | `src/pipeline/stages.py` | workflow §S6 |
| S6 | `ModelAssembler` (one builder per section) | not started | `src/model/assemble.py` | in-depth §9, DR49 |
| S6 | `ModelVN`, `ModelElement`, `AccessPolicy`, `AllowedFieldSet`, `StateModel`, `MinedConstraint` | not started | — | in-depth §9, Q-87 to Q-90 |
| S6 | `Freeze` (`freeze`, `load_frozen_model`) | stub | `src/model/versioning.py` | in-depth §9, Q-91 |
| S6 | `RSOModel`, `EvidenceTier`, `LifecycleStatus` | stub; shape differs from the docs (note 1); enums keep `MEDIUM` and `PROBED`, which must never be emitted | `src/model/rso.py` | in-depth §9, Q-87, Q-88 |
| S7 | `ProbeStage` | stub | `src/pipeline/stages.py` | workflow §S7 |
| S7 | `ProbeIntent`, `ProbePlanner` | not started | — | in-depth §10.3; `phase2_ai_proposal.md` §3 fallback |
| S7 | `ProbeTemplates` (`generate_probes` becomes `instantiate`) | stub | `src/probes/templates.py` | in-depth §10.3 |
| S7 | `ProbeSequence`, `ProbeStep`, `SequenceRunner` | not started | — | in-depth §10.3, contracts `Event.step_role` |
| S7 | `ProbeCase` | done (record) | `src/probes/templates.py` | workflow §6 |
| S7 | `ExpectationLint` | not started | — | workflow §S7, DR36 |
| S7 | `ObjectRegistry` | not started | — | in-depth §10.3 |
| S8 | `OracleStage` | stub | `src/pipeline/stages.py` | workflow §S8 |
| S8 | `OracleEvaluator` (`evaluate_probes` splits into `judgeable` and `load_context`) | stub | `src/oracle/evaluator.py` | in-depth §10.4 |
| S8 | `SequenceContext`, `D7Classifier`, `ExpectationLookup`, `EffectEvidence` (E1 two tiers, Q-76), `Combine`, `FindingBuilder` | not started | `src/oracle/` | workflow §7.2–§7.5, in-depth §10.4 |
| S8 | `OracleVerdict` | done (record) | `src/oracle/evaluator.py` | workflow §7 |
| S8 | typed `findings` table, `finding_evidence` | not started | `src/store/` | in-depth §2, Q-97 |
| S9 | `ReportStage` | stub | `src/pipeline/stages.py` | in-depth §11 |
| S9 | `ReviewQueueWriter` (entry format Q-95; applying rulings pending, Q-92) | stub | `src/control/review_queue.py` | in-depth §10.6 |
| S9 | `ReplayWriter` (`.http` per violation and needs_review; automatic replay pending, Q-93) | not started | — | in-depth §10.6, Q-94 |

### Notes for implementation

1. `RSOModel` in `src/model/rso.py` holds object instances (`objects: TrackedObject`), but in-depth §9 says `model_vN` holds type-level knowledge only, and instances belong in the run-scoped object registry (in-depth §10.3, PR-25). `ModelVN` above follows the docs; `RSOModel` should be reshaped into it, and `TrackedObject` should move into `ObjectRegistry`.
2. `OracleVerdict` and `Finding` overlap. The finding contract (`docs/Contracts/finding.schema.json`) is the export form, so `OracleVerdict` should either be dropped or carry every contract field; `FindingBuilder` writes the contract form directly.
3. `ProbePlanner` is the Phase 1 deterministic template order. The Phase 2 A5 planner (`plan_vN`, stage S6b, DR42) would replace its `enumerate_intents` and `order` without changing `ProbeStage`.
4. The gateway no longer refuses a write that skips the send policy (DR44). Each traffic stage therefore needs the test `test_stage_asks_send_policy` (in-depth §14) once it is built; the session module's login and refresh go through the same policy under stage `auth`.
5. Credentials never leave `SessionManager` memory: `actor_sessions` and replay files hold labels and placeholders only.
6. Statuses were read from `src/` on 2026-12-18 (commit `8a9a6e6` plus the send-policy, tag and inventory-loader changes of the same day). Update the annotation and the table row in the same edit when a class changes status.

## Source basis

`docs/Contracts/README.md`, `docs/Contracts/INVENTORY.md`, `docs/Taxonomy/families.yaml`, `docs/Workflows/Architecture.md`, `docs/Workflows/workflow.md`, `docs/Workflows/Architecture/` (in-depth §2, §5.5, §8, §9, §10), and the class/type definitions under `src/`. The planning-pipeline tracker also uses `docs/Workflows/decisions.md` (DR21, DR33–DR36, DR42–DR50, Q-19, Q-71 to Q-97) and `docs/Workflows/phase2_ai_proposal.md` §3.
