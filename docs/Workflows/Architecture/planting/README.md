# 10.1 `planting` (S4) [CORE]

[Architecture index](../../architecture_indepth.md)

**Purpose.** Create, for each creatable resource type, objects whose creator is known for certain, and record a working way to create more. Semantics: `workflow.md` S4 (purpose, steps 1–5, outputs table, VAmPI and crAPI worked examples).

**Evidence for the approach.**
- Producer-before-consumer creation from the spec's dependency inference, with runtime feedback pruning requests the service refuses: [P] RESTler (ICSE 2019; `related_works.md` A1, [A]): "a request is fuzzed only if the resources it depends on were created". The same idea, as a graph updated from responses: [P] Morest (ICSE 2022, A2, [A]) and RestTestGen's operation dependency graph (A3, [A]).
- Real request templates from captured traffic as the first choice of body: [P] Elbaum et al. IEEE TSE 2005 (user-session data as test input, G5, [A]); [C] Rapid7 AppSpider imports recorded traffic to drive attacks (`related_works.md` F9).
- Objects created by the test itself, so that ownership is known by construction: [P] Atlidakis et al. ICST 2020 (user-namespace rule: the checker creates the resource with one token and accesses it with another, C1.1, [A]); [P] EvoMaster 2604.00702 (security phase builds on prior calls that created state, C1.2, [R]).

**Interface sketch** (structure only):

```python
# planting/planner.py
@dataclass(frozen=True)
class PlantTarget:            # one creatable type
    resource: str
    create_op: str            # operation_id of the producer that creates it
    chain: tuple[str, ...]    # prefix(op) from analyzer flows.json, producers first
    source: str               # har_template | prefix_chain

def select_targets(operations, resources, deps, flows, fields, inventory) -> list[PlantTarget]: ...
    # creatable = op class `business`, POST (or PUT on a collection template), returns or reveals an id that
    # deps.json maps to a consumer param; `auth` ops never (users come from the inventory; sign-up is S7 only, Q-42)

# synth/body.py  (shared with S5 and S7, §10.0, Q-75)
def fill_body(op, actor, *, har_template, schema, earlier_responses, run_tag) -> RequestDraft: ...
    # order: actor's own HAR template (credentials replaced by the actor's session) > schema example >
    #        enum first value > earlier response values (ids from the registry of this stage) > type default

# planting/planter.py  (class SeedPlanter)
def plant(target, actor, session, ctx) -> PlantAttempt: ...
def record_binding(attempt, readback) -> BindingObservation: ...
def tenant_requirement_check(target, tenantless_actor, ctx) -> TenantCheck: ...

# planting/stage.py
def stage_plant(ctx) -> StageResult: ...
```

**Inputs.**

| Input | From | Used for |
|---|---|---|
| `operations.json`, `fields.json`, `deps.json`, `flows.json` (`prefix(op)`) | S2 analyzer | choose creatable types, chains, owner-field candidates (`ownership_bearing`) |
| imported events (`origin=import`) | S1 store | per-actor HAR request templates for create operations |
| `Inventory` (actors, sessions, identifiers, `business_rules.object_bindings` if any) | `inventory` | who plants; identifiers to recognise an owner field |

**Procedure.**
1. `select_targets` (sorted by resource). A HAR GET or a system-level operation (`createdb`-like, [§10.2](../inference/README.md) "No creatable target") is never a plant target.
2. For each target, for each actor with a non-anonymous session, for up to two sessions per actor: run the chain's producers (each a `prefix` request in the build sequence), then the create. Goal per type: ≥ 2 objects from ≥ 2 sessions per actor (`workflow.md` S4 outputs table), so that S6's support threshold can be met. [T] workflow S4; [A] two sessions per actor are enough, based on the assumption that the threshold (≥ 2 objects, ≥ 2 sessions) is the binding constraint.
3. **Runtime feedback** (per request): 2xx → success; 400/409 → unmet precondition: requeue once after the other targets (another type may create the missing precondition), refill the body once (e.g. unique-title retry, VAmPI); 401/403/404 → access-boundary note for S6 (`create_denied`), no retry; 5xx other than 502/503 → counted as a failed attempt (500 is no run-control signal, [§11.2](../pipeline/run-control.md)); 429 → handled by `client` (re-send once). Two failed attempts with satisfied preconditions → `unplanted`. [T] workflow S4 step 2; the two-attempt limit mirrors the dependency-refutation rule [T] DR19 ("two independent attempts").
4. **Readback and binding observation** after each 2xx: the creator's own GET of the object and the collection endpoint as the creator. **Planted** means the readback finds the new id (item GET 2xx, or the collection lists it). A 2xx whose object is not found, and any create of a type with neither an item GET nor a collection GET, is `unplanted` with reason `not_observable`: nothing can be judged on an object whose existence and state cannot be read (Q-85). Record `BindingObservation` (below). Owner-field rule: a field whose value equals one of the creator's inventory `identifiers`, or equals the creator's value on every object of that creator and differs between creators; candidates first from `fields.json` `ownership_bearing`. [A] based on the assumption that an owner field carries an identifier the inventory lists or a value constant per creator; [C] VAmPI `owner: "alice"` (workflow S4 example).
5. **Tenant-requirement check** once per type (workflow S4 step 4), as an **authenticated** actor without a tenant. An anonymous deny on a secured operation is explained by authentication and is not recorded as tenant evidence (Q-62, accepted 2026-12-16).
6. **Dependency feedback**: every producer value that a consumer accepted, with a readback showing the same object, is appended to `dep_feedback.jsonl` as a `confirmed` observation; two failures with satisfied preconditions as a `refuted` candidate. S6 applies them to the frozen graph ([§8](../spec/analyzer.md) "When: only in the build phase"). Within S4 the planner keeps an in-memory overlay so later targets benefit. [T] DR19, DR27. Snapshot pairs confirmed by the readback (the item GET returns the created id, the collection lists it) go to `resource_feedback.jsonl` (Q-72).

**Records** (internal 0.x).

```python
@dataclass(frozen=True)
class BindingObservation:
    resource: str; object_id: str; producing_event_id: str
    creator_actor: str; creator_session: str
    owner_field: str | None; owner_value_hash: str | None     # keyed hash (Q-51), never the raw value
    tenant_field: str | None; tenant_path_param: str | None; instance_tenant: str | None
    readback_event_ids: tuple[str, ...]

@dataclass(frozen=True)
class CreateRecipe:          # "working create chain and body template per type" (workflow S4 outputs)
    resource: str; create_op: str; chain: tuple[str, ...]
    body_template: dict; filled_from: dict[str, str]            # field → har | example | enum | response | default
    proven_by: tuple[str, ...]                                   # event ids of successful creates

@dataclass(frozen=True)
class Unplanted:
    operation_id: str; resource: str | None
    reason: str   # no_create_operation | needs_actor | precondition_unmet | out_of_band_value |
                  # create_denied | not_observable | refused_by_send_policy | server_error | budget_exhausted | actor_unavailable
    evidence: tuple[str, ...]
```

**Outputs** (run folder `artifacts/plant/`): `planted.jsonl` (one `BindingObservation` per object), `recipes.json` (`CreateRecipe` per type, read by S5 for sacrificial objects and by S7 for fresh objects), `tenant_checks.json`, `unplanted.json`, `dep_feedback.jsonl`, `resource_feedback.jsonl`, `plant_report.json` (counts per type and reason). Events in the store as above ([§10.0](../testing-core.md)).

**Send policy and scope** (Q-61, owner ruling 2026-12-16). An operation the analyzer identifies as the producer of a resource (`deps.json`: its response yields the id a consumer uses) has the effective tag `create`; that is what being a producer means, so S4 can send it before S5 has classified anything. S5 later confirms or overrides it from the footprint; the more restrictive tag wins (Q-19). The plant stage's fixed send rule is {create} ([§10.0](../testing-core.md)). The gateway plays no part in this: it only checks that the request is in scope ([§4](../gateway/README.md)). Evidence: [P] RESTler ICSE 2019 (A1) executes the producers it infers from the spec, with no prior tagging. Residual risk: a producer can also have a side effect beyond creating its object (e.g. a `POST` that resets state and returns an id); [A] based on the assumption that S4's surprise check (failure table below) and S5's footprint catch it after one occurrence on a disposable target.

**Failure handling.**

| Case | Behaviour |
|---|---|
| no creatable type at all (read-only API) | stage ends `ok`; the report recommends `isolation.mode: read_only` for the next run; S4 never changes the configured mode (Q-86) |
| every create of a type fails | type `unplanted`; S5 skips writes on that type; S6 leaves its bindings `unknown` |
| actor liveness fails | that actor's targets `actor_unavailable`; other actors continue |
| a create changes something outside its own object (collection shows another object changed or vanished) | stop planting that type; mark `terminal` suspicion in `plant_report` for S5 to confirm; liveness check | 
| stop signal / budget | as [§10.0](../testing-core.md) |

**Tests.** Plants only operations in `select_targets` (a HAR GET is never replayed); `auth` operations never planted; ≥ 2 sessions per actor when the inventory has them; 400 → one requeue then `unplanted`; 401/403 → no retry, recorded `create_denied`; owner field found on VAmPI-shaped fixture; owner value stored only as keyed hash; tenant check ignores an anonymous 401 on a secured create (Q-62); `dep_feedback` written for a consumer that accepted a producer id; asks `may_send` before every `client` call (`test_stage_asks_send_policy`); deterministic request order on identical inputs.

**Build order.** (1) `select_targets` + `fill_body` against fixture analyzer artifacts (no traffic); (2) `plant` through a fake `client`; (3) binding observation and recipes; (4) tenant check; (5) dep feedback. Done when the custom app and a VAmPI fixture produce `recipes.json` and `planted.jsonl` matching the workflow S4 example.
