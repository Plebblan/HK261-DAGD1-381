# 10.3 `probes` (S7) [CORE]

[Architecture index](../../architecture_indepth.md)

**Purpose.** Turn the frozen `model_vN` into probe sequences, one per (template, operation, actor pair, object type, field or edge), send them, and record every step as evidence with its role. Semantics: `workflow.md` S7 (expectation lint, cleanup), §6 templates, §7.1 `valid_request`, §9 identity checks.

**Evidence for the approach.**
- A sequence that first establishes state with legitimate calls, then splices in another user's (or no user's) call: [P] EvoMaster 2604.00702 (C1.2, [R]) "slice an existing test … then splice in a call by another user/without credentials"; many of its oracles need a prior 2xx call, which is our owner baseline.
- The same request replayed with a lower-privilege and with no session: [C] Autorize and AuthMatrix (`related_works.md` E1, E2); [C] StackHawk cross-profile BOLA/BFLA (F1).
- Readback by the affected party after the attack: [P] BACScan (D1, [R]) revisits the victim's status page and reports MBAC precision 100 % / recall 92.98 % against 62 % / 54.39 % for Burp+Autorize.
- One property added per mass-assignment test from abstract templates: [P] Corradini et al. ICSE 2023 (C3.1, [A]).
- F5 attack patterns (repeat a singleton, skip a waypoint): [P] Pellegrino & Balzarotti NDSS 2014 (D6, [A]).
- A nonexistent-id request beside the denied one to see existence leakage: [P] EvoMaster F204 (403 vs 404) (C1.2).

**Interface sketch.**

```python
# probes/planner.py  (class ProbePlanner; Phase 2 A5 replaces plan() only, DR42)
@dataclass(frozen=True)
class ProbeIntent:
    template: str                      # probe_template key, e.g. "F1.non_owner_same_tenant", "F3.W.one_extra_property"
    family_hypothesis: str
    operation_id: str; resource: str | None
    owner_actor: str | None; test_actor: str
    field: str | None; edge: tuple[str, str, str] | None     # (state_var, from, to)
def enumerate_intents(model, recipes, inventory, f3_candidates) -> list[ProbeIntent]: ...
def order(intents) -> list[ProbeIntent]: ...                    # deterministic order; every intent is planned (no request-count cut, Q-67)

# probes/templates.py  (existing ProbeCase; generate_probes becomes instantiate)
def instantiate(intent, recipe, model) -> ProbeSequence: ...    # steps with roles, unresolved ids as registry refs

# probes/lint.py  (class ExpectationLint, DR36)
def lint(intent, model) -> LintResult: ...                      # expectation_missing + oracle_type

# probes/runner.py
def run_sequence(seq, ctx, registry) -> SequenceOutcome: ...    # send policy → client per step; registry writes

# probes/registry.py  (class ObjectRegistry; run-scoped, evidence, never model)
def record(obj: RegistryEntry) -> None: ...
def update_state(object_id, state, event_id) -> None: ...

# probes/stage.py
def stage_probe(ctx) -> StageResult: ...
```

**Inputs.** Frozen `model_vN` (read-only; `test_freeze_immutable`; its `resources` section gives each operation's type and kind), `artifacts/plant/recipes.json`, `f3_candidates.json`, `tags.json` (through the send policy), `volatile_masks.json`, `Inventory`, configuration (`signup_probes`, `budgets`).

**Sequence shape.** Every sequence is built from the same step roles, which are the frozen `Event.step_role` values (contracts §5):

| Role | What | Judged |
|---|---|---|
| `prefix` | `recipe.chain` producers and the create, as the owner, fresh objects | no |
| `baseline` | the legitimate user's own request of the attack's operation: the object's owner (F1, F3-W, F4) or, for F2, an actor whose cell is `allow` (F3-R and F5 have none, Q-69) | no |
| `readback` (before) | object GET and collection as the affected party, for writes, deletes and transitions | no |
| `attack` | the one deliberate mutation of the template | **yes** |
| `readback` (after) | same reads as before | no |
| `nonexistent_id` | same actor, same operation, an id from `synth.nonexistent_id` (observed format, never created in the run; Q-75) | no |

`action_id = <sequence_id>:<step_idx>`; `sequence_id = s-<n>`; `probe_template` on every event of the sequence; template keys follow the frozen pattern `^F[1-5](\.[RW])?\.[a-z0-9_]+$`.

**Templates → steps** (keys proposed for the open `probe_template` vocabulary; semantics `workflow.md` §6):

| Key | prefix | baseline | attack | readbacks | nonexistent_id |
|---|---|---|---|---|---|
| `F1.non_owner_same_tenant` | owner creates X | owner op on X | same-tenant non-owner op on X | writes: before/after as owner | yes, same non-owner |
| `F1.anonymous` | owner creates X | owner op on X | anonymous op on X, only where the operation is unsecured (workflow §6) | writes: before/after | yes |
| `F2.deny_cell` | the permitted actor creates the object, if the operation needs one | permitted actor (cell `allow`) runs the operation | the lower actor (cell `deny`) runs the restricted operation | writes: before/after as the permitted actor | no |
| `F3.R.read_fields` | owner creates X | — (attack is a legitimate read) | each actor reads X it may access; the response is compared with what that actor's frontend displays, i.e. its `allowed_field_set` (D8) | — | no |
| `F3.W.one_extra_property` | owner creates X | valid owner write | same write + one `f3_candidate` | before/after as owner | no |
| `F3.W.signup` | — | throwaway sign-up, valid body | throwaway sign-up + one candidate | each throwaway reads its own profile | no |
| `F4.cross_tenant_read` / `_write` / `_list` | tenant-2 owner creates X | owner op on X | tenant-1 actor op on X / list | writes: before/after; list contents | yes |
| `F5.skip_step` / `repeat_single_use` / `reverse_final` / `disallowed_source` | owner drives X from its initial state to the constraint's source state: the shortest path over declared and observed edges using only operations in the probe send set (deterministic ties); no path → intent `source_state_unreachable`, nothing sent (Q-89) | — | permitted actor calls the attempted edge | state variable and side-effect records before/after | no |

Baselines (Q-69, owner ruling 2026-12-16). **F2:** the baseline is a legitimate user of the operation, an actor whose `operation_permissions` cell is `allow`. When the model has no such actor (e.g. [C] VAmPI's "Only Admins" `DELETE /users/v1/{username}` with no admin in the inventory), the attack is still sent, `valid_request` is judged on (a) and (b), and the verdict is fixed in advance to `needs_review` with `review_reason: no_observable` (vocab 1.2.0, accepted 2026-12-16; general for any step no observation can decide). Reason: without a permitted actor's successful call, a deny cannot be told apart from a request the app refuses from anyone. **F3-R and F5:** no baseline; `valid_request` (c) reads "the prefix succeeded". F3-R compares each actor's response with what that actor's frontend displays (`allowed_field_set`, D8), so it needs no owner comparison.

**Procedure (`stage_probe`).**
1. `enumerate_intents` from the model: F1/F4 for every (type with a recipe, object operation, actor pair) by binding and tenant; F2 for every `deny` cell; F3-R per (operation, actor context) with an `allowed_field_set` entry or the sensitive-pattern list, the reader being the object's owner or an actor whose cell for the read is `allow` (Q-98); F3-W per `f3_candidate` of a write operation; F5 per declared rule or mined constraint. Throwaway sign-up only for sign-up operations with candidates, capped by `signup_probes.max_throwaway_accounts` (Q-42).
2. `order`: sort deterministically (family, operation, actor pair, field or edge). No prioritization: sequences run in that order until the request cap is reached (if one is set), then the stage ends and the report lists the intents not sent (Q-67, owner ruling 2026-12-16). Sending speed is set by run control (rate, [§11.2](../pipeline/run-control.md)).
3. Per intent: `lint` (DR36). A failing lint still runs, with `expectation_missing = true` and a fixed `needs_review` verdict for S8.
4. Send-policy check for the attack's operation (stage `probe`): a tag outside the probe set (`terminal`, `session_affecting`, `unknown`) → `skipped_by_config` (workflow S7), counted, no sequence sent. A `terminal_planted` attack (delete or takeover) is sent only on the object created in this sequence's prefix (Q-83); this is how delete BOLA/BFLA ([C] crAPI Challenge 7) and `F5.reverse_final` are reached.
5. `instantiate` + `run_sequence`: each step asks `may_send` then `client`; every created object goes to the registry (`creator_actor`, `creator_session`, `tenant`, `producing_event_id`, `sequence_id`, state after each step).
6. `valid_request` is computed at send time for the attack (workflow §7.1 a–c) and written on the event. If the `prefix` or `baseline` fails, the attack is **not sent**; the sequence is recorded in `probe_report.json` as `baseline_failed` or `prefix_failed` (Q-65, accepted 2026-12-16).
7. `identity_risk` attacks (target field is role, tenant, owner or permission) are followed by a liveness and identity check of the attacker; a changed identity is recorded on the event metadata for S8 and the actor is retired for the rest of the stage (workflow §9).
8. After an attack with observed effect the object is never reused (principle 9); the next sequence plants its own.

**Object registry** (moved from v0.10 §10.6; provisional 0.x, contracts §8; written by `probes`, read by `oracle`; evidence, never model): per created object `object_id`, `resource`, `creator_actor`, `creator_session`, `tenant`, `state` after each step, `producing_event_id`, `sequence_id`. Supplies `object_id_origin`, `actor_tenant_id`, `object_tenant_id` and the from-state of `attempted_edge`. Exported as `registry.jsonl` (Q-50).

**Owner baseline** (moved from v0.10 §10.4): every sequence starts with the owner's own request on the target object, giving the allow response the attack is compared with (status, normalized body hash, body-key set, length band, ownership-index match). Volatile fields are masked with S5's `volatile_masks.json`; if the baseline and an immediate owner re-read differ in an unmaskable way, the sequence is `baseline_unstable` and its write verdicts go to `needs_review`. Deny responses are never required: violations are judged by baseline match or by the target's data appearing in the body; anonymous and nonexistent-id requests are ordinary steps, not a separate phase. [T] DR24.

**Outputs.** Events with roles (store), `registry.jsonl`, `artifacts/probe/sequences.jsonl` (intent, lint result, step event ids, outcome), `probe_report.json` (intents enumerated, planned, sent, skipped by reason, lint failures per oracle type → `run.json` `counts.expectation_missing_by_oracle`).

**Failure handling.**

| Case | Behaviour |
|---|---|
| no recipe for the type | intents for that type not instantiated; reported `no_recipe` |
| lint fails | sequence runs; `expectation_missing` |
| tag outside the probe set | `skipped_by_config`, nothing sent |
| prefix or baseline fails | attack not sent; `prefix_failed` / `baseline_failed` (Q-65) |
| 429 on any step | `client` re-sends once ([§11.2](../pipeline/run-control.md) rule 5); a second 429 on prefix or baseline invalidates the sequence |
| actor unavailable | attack event carries it; no verdict (contracts §7.1) |
| identity changed after an `identity_risk` attack | recorded; actor retired |
| stop / budget | [§10.0](../testing-core.md); unsent intents counted |

**Tests.** Every sequence's first system step for the target object is `baseline` (or `prefix`); exactly one `attack` per sequence; F3-W adds exactly one property; F2 is only generated from `deny` cells (never from a HAR "seen under a higher role" observation, principle 8); probes never write `model_vN`; lint failure still sends and marks `expectation_missing`; tags outside the probe set send nothing; registry entry for every created object; throwaway credentials never used after the sign-up sequence; deterministic order; every intent planned; asks `may_send` with scope `probe`.

**Build order.** (1) registry + sequence records (no traffic); (2) `instantiate` for `F1.non_owner_same_tenant` and `F2.deny_cell` (the role-matrix and BOLA baselines of Phase 1); (3) lint; (4) `run_sequence` through a fake `client`; (5) F3-W, F3-R; (6) F4; (7) F5; (8) sign-up template.
