# Class Diagram

This diagram summarizes the domain records and implemented component classes in `src/`, using the contracts in `docs/Contracts/`, taxonomy in `docs/Taxonomy/families.yaml`, and stage/design semantics in `docs/Workflows/`. It is a module level view: function-only modules (such as analyzers, the gateway engine, and export helpers) are represented as packages rather than invented classes.

Solid associations show data ownership or collaboration visible in the implementation. Dashed dependencies show pipeline/design flow. **Scaffold** marks types whose main operation is still a `NotImplementedError` stub. A contract entity does not imply a dedicated Python dataclass: `Finding` is stored as a contract dictionary.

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
    +hosts
    +actors: ActorConfig
    +seed_objects
    +resolve_actor()
    +get_credentials()
  }
  class ActorConfig {
    +label
    +role
    +tenant
    +credential_source
    +identifiers
  }
  class AnalyzerArtifacts {
    operations
    fields
    dependencies
    flows
  }
}

namespace Model {
  class RSOModel {
    +version
    +actors
    +objects: TrackedObject
    +operations
    +field_policies
    +frozen
  }
  class TrackedObject {
    +object_id
    +resource_type
    +owner
    +tenant
    +tier: EvidenceTier
    +status: LifecycleStatus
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
  class SeedPlanter {
    +client
    +inventory
    +plant_from_flows() scaffold
  }
  class PlantingResult {
    +planted: PlantedObject[]
    +unplanted_operations
    +errors
  }
  class PlantedObject {
    +object_id
    +resource_type
    +owner
    +operation_id
    +evidence_event_id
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

NormalizedSpec "1" *-- "0..*" NormalizedOperation
Inventory "1" *-- "0..*" ActorConfig
RSOModel "1" *-- "0..*" TrackedObject
TrackedObject --> EvidenceTier
TrackedObject --> LifecycleStatus
ObservedStateGraph "1" *-- "0..*" StateNode
ObservedStateGraph "1" *-- "0..*" StateEdge
StateEdge --> LifecycleStatus

SeedPlanter --> Inventory
SeedPlanter --> GatewayClient
SeedPlanter ..> AnalyzerArtifacts
PlantingResult "1" *-- "0..*" PlantedObject
ProbeCase ..> RSOModel
OracleVerdict ..> RSOModel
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
Store ..> RunManifest : exports
StoreWriter --> Store
StoreWriter ..> ControlPort : backpressure signals
Event "0..*" --> "1" Run
Finding "0..*" --> "1" Event : judged event
Finding "0..*" --> "1" Run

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

- `Run`, `Event`, and `Finding` are the principal persisted/exported entities. A `Finding` refers to its judged `Event` and `Run`; its family is exactly one of F1–F5, with F3 subtype `R` (read) or `W` (write). Verdicts are `violation`, `safe`, or `needs_review`; evidence levels are E0–E3.
- `Finding` is a JSON-compatible mapping validated and exported by `src/store/contracts.py`, rather than a declared source class. `RunManifest` is constructed during export from stored run, event, and finding records.
- `RSOModel` is the type-level model frozen for oracle use. Runtime object instances created during a run are represented separately by the provisional object registry / `PlantedObject`; they are evidence, not model-owned instances.
- The documented flow is input normalization and analysis → model assembly/freeze → planting and inference → probe cases → oracle verdicts → findings and exports. The current pipeline stage registry exists, but most stage functions and several domain operations remain stubs.
- The gateway checks request scope and allowlist. Destructiveness and stage approval are resolved before sending by inference/send policy (or the crawler unsafe-method guard); the `GatewayClient` owns normalized admission, audit, send, response recording, and run-control signals.

## Planning pipeline (S4–S8): implementation tracker

This part follows the request path of the testing stages: plant (S4), infer and classify (S5), assemble and freeze the model (S6), plan and send probes (S7) and judge them (S8). Every class carries its status as an annotation, and the table below repeats it with the file to look at:

- `<<done>>`: implemented and tested in `src/`.
- `<<stub>>`: the type exists in `src/`, but its main operation raises `NotImplementedError` (same meaning as **Scaffold** above).
- `<<not started>>`: defined by the docs only, with no code yet. The names of these classes are proposed here; the docs define what they hold, not what they are called.

Send decisions are made on the planner side, before `GatewayClient` (DR44): every traffic stage asks `SendPolicy` (or the crawler's `UnsafeGuard`) first, and the gateway checks only scope and the allowlist.

```mermaid
classDiagram
direction LR

namespace SendDecision_DR44 {
  class SendPolicy {
    <<done>>
    +RESTRICTIVENESS
    +effective_destructiveness(declared, learned) EffectiveTag
    +may_send(method, tag, stage, approval_scopes) SendDecision
  }
  class EffectiveTag {
    <<done>>
    +tag
    +source: declared | learned | none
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
  class ApprovalScopes {
    <<not started>>
    +classify: tags
    +probe: tags
  }
}

namespace S4_Plant {
  class PlantingStage {
    <<stub>>
    +stage_plant(ctx) StageResult
  }
  class SeedPlanter_ {
    <<stub>>
    +plant_from_flows(flows, run_id) PlantingResult
  }
  class PlantingResult_ {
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
  class UnknownOpClassifier {
    <<not started>>
    +order(operations) suspected order
    +classify_on_sacrificial(op) DestructivenessTag
    +liveness_check(actor)
  }
  class Footprints {
    <<stub>>
    +normalized_hash(payload, version)
    +compute_footprint(op, before, after) EffectFootprint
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
    +infer_destructiveness_tags(operations, events)
  }
  class DestructivenessTag {
    <<enumeration>>
    READ
    CREATE
    MUTATE
    ADVANCE
    TERMINAL
    SESSION_AFFECTING
    UNKNOWN
  }
  class TagOverlay {
    <<not started>>
    +version
    +tags_hash
    +tags: operation_id to tag
    +conflicts
  }
  class StateObservation {
    <<not started>>
    +resource
    +state_var
    +from_state
    +to_state
    +operation_id
    +role
  }
}

namespace S6_AssembleFreeze {
  class AssembleStage {
    <<stub>>
    +stage_assemble_freeze(ctx) StageResult
  }
  class ModelAssembler {
    <<not started>>
    +assemble(artifacts, observations, inventory, crawl_trace) ModelVN
  }
  class ModelVN {
    <<not started>>
    +version
    +actors
    +access_policy: AccessPolicy
    +allowed_field_set: AllowedFieldSet
    +state_model: StateModel
    +conflicts
    +normalization_version
    +tags_hash
    +allowlist_hash
    +hints_hash
  }
  class ModelElement {
    <<not started>>
    +value
    +source
    +status: LifecycleStatus
    +support: objects, sessions, actors
    +evidence: event ids
  }
  class AccessPolicy {
    <<not started>>
    +operation_permissions
    +object_bindings
    +public_projection
    +ownership_rules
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
    +kind: allowed_from | precedes | single_use | final | bounds
    +support
    +status
  }
  class ReviewQueue {
    <<not started>>
    +entries
    +accept(entry) human_confirmed in vN+1
  }
  class Versioning {
    <<stub>>
    +freeze_model(model, store, reason)
    +load_frozen_model(store, version)
  }
  class RSOModel_ {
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
  class ProbePlanner {
    <<not started>>
    +plan(model, families) ProbeSequence[]
    +budget
  }
  class ProbeTemplates {
    <<stub>>
    +generate_probes(model, families) ProbeCase[]
  }
  class ProbeSequence {
    <<not started>>
    +sequence_id
    +family hypothesis
    +probe_template
    +steps: ProbeStep[]
  }
  class ProbeStep {
    <<not started>>
    +step_idx
    +step_role: baseline | attack | readback | nonexistent_id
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
    +check(probe, model, lint_against) expectation_missing
  }
  class ObjectRegistry {
    <<not started>>
    +record(object_id, resource, creator_actor, creator_session, tenant, producing_event_id, sequence_id)
    +update_state(object_id, state)
  }
}

namespace S8_Oracle {
  class OracleStage {
    <<stub>>
    +stage_oracle(ctx) StageResult
  }
  class OracleEvaluator {
    <<stub>>
    +evaluate_probes(model, events) OracleVerdict[]
  }
  class D7Classifier {
    <<not started>>
    +classify(event, access_policy, registry) family, flags
  }
  class EffectEvidence {
    <<not started>>
    +level(event, readbacks) E0-E3
    +response_class
  }
  class ExpectationLookup {
    <<not started>>
    +lookup(family, event, model) tag, source, status, tier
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

SendPolicy ..> EffectiveTag
SendPolicy ..> SendDecision
SendPolicy ..> TagOverlay : learned tags
SendPolicy ..> ApprovalScopes
PlantingStage ..> SendPolicy : asks before send
InferStage ..> SendPolicy : asks before send
ProbeStage ..> SendPolicy : asks before send

PlantingStage --> SeedPlanter_
SeedPlanter_ ..> PlantingResult_

InferStage --> UnknownOpClassifier
InferStage --> Footprints
UnknownOpClassifier --> Tagging
Footprints ..> EffectFootprint
Tagging ..> DestructivenessTag
Tagging ..> TagOverlay : writes tags.json
InferStage ..> StateObservation : records

AssembleStage --> ModelAssembler
ModelAssembler ..> StateObservation
ModelAssembler ..> ModelVN : builds
ModelAssembler ..> ReviewQueue : mined constraints, inferred bindings
ModelVN *-- AccessPolicy
ModelVN *-- AllowedFieldSet
ModelVN *-- StateModel
StateModel *-- MinedConstraint
AccessPolicy ..> ModelElement : cells are
AssembleStage --> Versioning
Versioning ..> RSOModel_ : current record, to be replaced by ModelVN

ProbeStage --> ProbePlanner
ProbePlanner --> ProbeTemplates
ProbePlanner ..> ModelVN : reads frozen
ProbePlanner ..> ProbeSequence : plans
ProbeSequence *-- ProbeStep
ProbeStep --> ProbeCase_
ProbeStage --> ExpectationLint
ProbeStage --> ObjectRegistry : writes

OracleStage --> OracleEvaluator
OracleEvaluator --> D7Classifier
OracleEvaluator --> ExpectationLookup
OracleEvaluator --> EffectEvidence
OracleEvaluator ..> ObjectRegistry : reads
OracleEvaluator ..> ModelVN : reads frozen
OracleEvaluator ..> OracleVerdict_
```

Names ending in `_` (`SeedPlanter_`, `PlantingResult_`, `RSOModel_`, `ProbeCase_`, `OracleVerdict_`) are the same classes as in the diagram above, repeated here so this diagram reads on its own. Function-only modules (`send_policy.py`, `footprints.py`, `tagging.py`, `versioning.py`, `templates.py`, `unsafe_guard.py`) are drawn as one box per module, as in the main diagram.

### Progress table

| Stage | Class | Status | Where | Defined in |
|---|---|---|---|---|
| all traffic stages | `SendPolicy`, `EffectiveTag`, `SendDecision` | done | `src/inference/send_policy.py` | in-depth §4.1, DR44, Q-19 |
| S1b | `UnsafeGuard` | done | `src/capture/unsafe_guard.py` | DR37, in-depth §10.5 |
| all traffic stages | `ApprovalScopes` | deleted 2026-12-16: per-stage tag sets are constants in `send_policy.py` (DR10 superseded, Q-71) | `src/inference/send_policy.py` | in-depth §10.0 |
| S4 | `PlantingStage` | stub | `src/pipeline/stages.py` | workflow §S4 |
| S4 | `SeedPlanter` | stub | `src/planting/planter.py` | in-depth §10.1 |
| S4 | `PlantingResult`, `PlantedObject` | done (records) | `src/planting/planter.py` | workflow §S4 |
| S5 | `InferStage` | stub | `src/pipeline/stages.py` | workflow §S5 |
| S5 | `UnknownOpClassifier` | not started | — | in-depth §10.2, DR21 |
| S5 | `Footprints` (`normalized_hash`, `compute_footprint`) | stub | `src/inference/footprints.py` | DR25, DR26 |
| S5 | `EffectFootprint` | done (record) | `src/inference/footprints.py` | DR25 |
| S5 | `Tagging`, `DestructivenessTag` | stub (enum done) | `src/inference/tagging.py` | workflow §S5 item 3 |
| S5 | `TagOverlay` (`tags.json`) | not started | — | Q-19, in-depth §10.2 |
| S5 | `StateObservation` | not started | — | workflow §S5 item 4 |
| S6 | `AssembleStage` | stub | `src/pipeline/stages.py` | workflow §S6 |
| S6 | `ModelAssembler` | not started | — | in-depth §9, DR33 |
| S6 | `ModelVN`, `ModelElement`, `AccessPolicy`, `AllowedFieldSet`, `StateModel`, `MinedConstraint` | not started | — | in-depth §9, workflow §5, DR35, DR39 |
| S6 | `ReviewQueue` | not started | — | in-depth §9, workflow §S9 |
| S6 | `Versioning` (`freeze_model`, `load_frozen_model`) | stub | `src/model/versioning.py` | in-depth §9 |
| S6 | `RSOModel` | stub; shape differs from the docs (see note 1) | `src/model/rso.py` | in-depth §9 |
| S7 | `ProbeStage` | stub | `src/pipeline/stages.py` | workflow §S7 |
| S7 | `ProbePlanner` | not started | — | workflow §6; `phase2_ai_proposal.md` §3 fallback |
| S7 | `ProbeTemplates` (`generate_probes`) | stub | `src/probes/templates.py` | workflow §6 |
| S7 | `ProbeSequence`, `ProbeStep` | not started | — | workflow §6, contracts `Event.step_role` |
| S7 | `ProbeCase` | done (record) | `src/probes/templates.py` | workflow §6 |
| S7 | `ExpectationLint` | not started | — | workflow §S7, DR36 |
| S7 | `ObjectRegistry` | not started | — | in-depth §10.3 |
| S8 | `OracleStage` | stub | `src/pipeline/stages.py` | workflow §S8 |
| S8 | `OracleEvaluator` (`evaluate_probes`) | stub | `src/oracle/evaluator.py` | workflow §7.5 |
| S8 | `D7Classifier`, `ExpectationLookup`, `EffectEvidence` | not started | — | workflow §7.2–§7.4, DR34 |
| S8 | `OracleVerdict` | done (record) | `src/oracle/evaluator.py` | workflow §7 |

### Notes for implementation

1. `RSOModel` in `src/model/rso.py` holds object instances (`objects: TrackedObject`), but in-depth §9 says `model_vN` holds type-level knowledge only, and instances belong in the run-scoped object registry (in-depth §10.3, PR-25). `ModelVN` above follows the docs; `RSOModel` should be reshaped into it, and `TrackedObject` should move into `ObjectRegistry`.
2. `OracleVerdict` and `Finding` overlap. The finding contract (`docs/Contracts/finding.schema.json`) is the export form, so `OracleVerdict` should either be dropped or carry every contract field.
3. `ProbePlanner` is the Phase 1 deterministic template order. The Phase 2 A5 planner (`plan_vN`, stage S6b, DR42) would replace its `plan()` without changing `ProbeStage`.
4. The gateway no longer refuses a write that skips the send policy (DR44). Each traffic stage therefore needs the test `test_stage_asks_send_policy` (in-depth §14) once it is built.
5. Statuses were read from `src/` on 2026-12-15, with the DR44 and DR43 changes in the working tree. Update the annotation and the table row in the same edit when a class changes status.

## Source basis

`docs/Contracts/README.md`, `docs/Contracts/INVENTORY.md`, `docs/Taxonomy/families.yaml`, `docs/Workflows/Architecture.md`, `docs/Workflows/workflow.md`, `docs/Workflows/architecture_indepth.md`, and the class/type definitions under `src/`. The planning-pipeline tracker also uses `docs/Workflows/decisions.md` (DR21, DR33–DR36, DR42–DR44, Q-19) and `docs/Workflows/phase2_ai_proposal.md` §3.
