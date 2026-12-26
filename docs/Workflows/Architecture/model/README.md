# 9. `model` (L4): oracle inputs, assembled at S6 [CORE]

[Architecture index](../../architecture_indepth.md)

**Purpose.** Turn the build-phase outputs into one frozen, type-level `model_vN` whose sections are exactly what the `families.yaml` oracle types require (DR33), with provenance on every element. Traffic-free and deterministic. Semantics, evidence and thresholds: `workflow.md` §5. Module design ruled in design-gap Block 4 (DR49, Q-87 to Q-91).

**Evidence for the approach.** Assembly with provenance and "observed is not normative": [P] Xu & Stoller 2014 (mined policies are a lower bound and can contain grants that should not exist). Type-level ownership from objects the test created: [P] Atlidakis et al. ICST 2020 (user-namespace rule). Mined F5 constraints from traces: [P] Synoptic FSE 2011; [P] BLOCK ACSAC 2011.

**Element record:** `value`, `source` (`inventory | openapi | crawler | inferred_har | inferred_runtime | human_review`), `status` (`inferred | human_confirmed | rejected`), `support` {objects, sessions, actors}, `evidence` [event ids]. `probed` is never emitted: probes never write the model (principle 3), and runtime evidence from S4/S5 is counted in `support` (Q-88). The frozen contract keeps `probed` in its enum (DR41); the tool simply does not produce it.

**Precedence and conflicts** (Q-90). Inventory beats every inferred source, always; then human review; then OpenAPI (for the facts D2 and D8 allow); then inferred. When an inferred element disagrees with a declared one, the declared value is the one in the model and the one the oracle uses, and the disagreement is written to `conflicts` and the review queue (never silently dropped). [T] workflow §5, DR31.

**Interface sketch** (structure only):

```python
# model/assemble.py   one pure builder per section; no I/O
def build_actors(inventory, identity_reads) -> Actors
def build_resources(resources_json, resource_feedback, inventory) -> Resources          # Q-72
def build_permissions(inventory, openapi, har_events, s4_s5_results, crawler, actors) -> Permissions
def build_bindings(binding_obs, projections, list_snapshots, tenant_checks, inventory, actors) -> Bindings   # tiers, Q-87
def build_field_sets(inventory, crawler_trace, openapi) -> FieldSets
def build_state_model(inventory, traces_json, state_observations) -> StateModel           # Q-89
def assemble(inputs) -> ModelDraft            # calls the builders, collects conflicts and review entries
# model/freeze.py
def freeze(draft, run) -> FrozenModel         # canonical JSON, hash, version; raises on an existing version
# model/stage.py
def stage_assemble_freeze(ctx) -> StageResult
```

**Inputs.** `operations.json`, `fields.json`, `deps.json` (with `dep_feedback.jsonl` applied), `flows.json`, `resources.json` + `resource_feedback.jsonl`, `traces.json` ([§8](../spec/analyzer.md) f); S4 `tenant_checks.json`, create runtime feedback; S5 `planted.jsonl`, `tags.json`, `volatile_masks.json`, `projections.jsonl`, `state_observations.jsonl`, footprints with their collection snapshots; crawler `field_access.json` and crawler events (if any); the inventory; the actors' identity reads.

**Sections.**

| Section | Built from | Rule | Required by |
|---|---|---|---|
| `actors` | inventory, identity read | labels, session ids (never secrets), role, tenant, each with its source: inventory first, else the identity read (`inferred_runtime`; a role string, or `admin` / `non_admin` from a boolean flag). **Actor context** = (role, tenant); the actor label when no role is known (Q-73) | all |
| `resources` | `resources.json`, `resource_feedback.jsonl`, inventory `resources` | types, operation kinds and target types, snapshot pairs, identity read; inventory entries win (Q-72) | S7, S8 |
| `access_policy.operation_permissions` | inventory `role_operations`, OpenAPI `security`, HAR, S4/S5 successes, crawler (DR40) | (actor context, operation) → `allow / deny / unknown`; deny only from inventory (exhaustive) or OpenAPI `security` for anonymous; inferred cells are allow-only and need ≥ 2 sessions in the context | `differential_authorization`; D7 |
| `access_policy.object_bindings` | inventory `object_bindings`, S5 binding observations (Q-105), S4 tenant checks, S5 projections | per type: `user`, `tenant` flags, `unknown`; tenant rule (DR33); `public_projection` per (type, list operation) (DR39); label-fallback default = weak `user` binding (Q-74) | F1, F4 |
| `access_policy.ownership_rules` | as above, plus list snapshots | per type: owner field, tenant field or path parameter, and **tier**: **strong** = the owner field equals the creator on every planted object, *or* the list is scoped to its creator (Q-87, below); **weak** = otherwise, with `visible_to` = the actor contexts whose lists showed the object. `medium` is never emitted (kept in the frozen enum) | F1, F4 |
| `access_policy.safe_status_overrides` | inventory only | per operation | D3 |
| `allowed_field_set` | inventory `field_policy`, crawler trace, OpenAPI | (operation, actor context, R/W) → field set + `allowed_field_source`; D8 order; frozen sensitive-pattern list | `property_policy_diff` |
| `state_model` | inventory `state_rules`, `traces.json`, S5 state observations | state variables (workflow §5.3.1), edges, declared rules, mined constraints with support and status (Q-89, below) | `state_invariant` |
| `conflicts` | all builders | declared vs inferred disagreements; the declared value is used | review queue |
| `normalization_version`, `tags_hash`, `allowlist_hash`, `hints_hash`, `inventory_hash` | run | reproducibility | all |

**Scoped list ⇒ strong tier** (Q-87, owner ruling 2026-12-18: an object that other actors cannot see in their lists is owner-bound, whether by design or for lack of a role or tenant check). Strong only when all three hold, so that pagination, default sorting or a filter is not mistaken for scoping: (a) the creator's collection GET lists the object; (b) the same collection GET as ≥ 2 other sessions does not; (c) each of those lists does contain that actor's own planted objects of the type. Any guard missing → weak. Support ≥ 2 objects. [P] Atlidakis et al. ICST 2020; [A] based on the assumption that a list which shows each actor its own objects and not the others' is scoped by owner.

**Mined state constraints** (Q-89). Candidates are mined Synoptic-style from `traces.json` (one trace per object id and session, [§8](../spec/analyzer.md) f): `allowed_from`, `precedes`, `single_use`, `final`, with support ≥ 2 objects and ≥ 2 sessions and no counterexample **in the HAR**. S5 confirms them: each state-changing write runs on two sacrificial objects from two sessions ([§10.2](../inference/README.md) step 3). An S5 edge that agrees adds support; an S5 edge that **contradicts** a HAR-mined constraint does **not** delete it (the app may be accepting an invalid transition): the constraint stays `mined`, its review entry carries `runtime_counterexample` (event ids), and the tester rules it a vulnerability or a wrong rule. HAR alone never makes a transition valid (principle 8). Declared `state_rules` override both. [P] Synoptic FSE 2011 (counterexample semantics deliberately softened); [P] Xu & Stoller 2014; [T] DR35, principle 2.

**No object instances.** Instance facts (creator, tenant, state, producing event) live in the run-scoped object registry ([§10.3](../probes/README.md)), evidence, not model. An object created inside a probe sequence is strong by construction. [T] principle 3, DR21.

**Review queue entries** written at S6: every inferred binding, projection and ownership tier, every mined constraint (with `runtime_counterexample` when present), every conflict. How accepted entries reach a later model (write-back, lineage, re-judging) is pending until the full pipeline is built (Q-92); in Phase 1 the queue is a report the tester reads, and confirmed rules are added to the inventory by hand.

**Storage and freeze** (Q-91). `freeze` writes `artifacts/model/model_v1.json` (canonical JSON, sorted keys) in the run folder and a row `(run_id, version, sha256, reason)` in `model_versions`; N counts within the run and starts at 1. `model_vN` is immutable; the oracle reads only a frozen snapshot and refuses an event whose `model_version` differs ([§10.4](../oracle/README.md)). Provisional 0.x (contracts §8).

**Outputs.** `artifacts/model/model_v1.json`, `review_queue.json` entries, `model_report.json` (elements per section × source × status; conflicts; types per tier; constraints mined, confirmed, with counterexamples).

**Failure handling.**

| Case | Behaviour |
|---|---|
| a required input artifact is missing (stage did not run) | the sections that need it stay empty (`unknown` everywhere); recorded in `model_report.json`; S7 lint then marks the affected probes `expectation_missing` |
| contradictory inventory entries | config/inventory validation already fails closed before the run; S6 never sees them |
| a version already exists | `freeze` raises (`stage_error`) |

**Tests.** Duplicate version raises; weak evidence never becomes strong; a list missing the other actor's own objects never makes a type strong (Q-87 guard c); no `medium` tier and no `probed` status emitted; probes cannot write a frozen model; inferred permission cells are never `deny`; a type with an observed tenant-less instance is never tenant-bound; a returned field outside the type's public projection is never implicitly allowed; `field_policy` outranks crawler and OpenAPI; inventory beats every inferred value and the conflict is listed (Q-90); a declared `state_rules` entry overrides a mined constraint; an S5 counterexample keeps the constraint and attaches `runtime_counterexample` (Q-89); no instance data in `model_vN`; a label-fallback default binding never yields `violation` (Q-74); `resources.json` bytes do not change after S5 (Q-72); identical inputs give byte-identical `model_v1.json`.

**Build order.** (1) element record, `freeze` and storage; (2) `actors`, `resources`, `operation_permissions` (enough for F2 and D7); (3) `object_bindings` and `ownership_rules` with the Q-87 guards (F1); (4) `allowed_field_set` (F3); (5) `state_model` with mining and S5 confirmation (F5); (6) review entries and the report.
