# 10.1 `planting` (S4) [CORE]

[Architecture index](../../architecture_indepth.md)

**Purpose.** Create, for each creatable resource type, objects whose creator is known for certain, and record a working way to create more. S4 only creates; S5 reads the objects back and confirms them ([§10.2](../inference/README.md), Q-105). Semantics: `workflow.md` S4 (purpose, steps 1–5, outputs table, VAmPI and crAPI worked examples).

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
    parent: str | None        # type of the object the new one is created under (Q-107)
    parent_param: str | None  # create-path parameter holding that object's id
    chain: tuple[str, ...]    # creates of the objects above it, outermost first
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
def record_created(attempt) -> CreatedObject: ...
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
1. `select_targets` (sorted by resource, a nested type after its parent). A HAR GET or a system-level operation (`createdb`-like, [§10.2](../inference/README.md) "No creatable target") is never a plant target.
2. For each target, for each actor with a non-anonymous session, for up to two sessions per actor: run the create. A nested type (Q-107) is created under an object of its parent type that the same actor created before, in the same session when there is one, and each child gets another parent; when the parent was not created the child is `parent_not_created`. Other producers (`flows.json` chains) are not built. Goal per type: ≥ 2 objects from ≥ 2 sessions per actor (`workflow.md` S4 outputs table), so that S6's support threshold can be met. [T] workflow S4; [A] two sessions per actor are enough, based on the assumption that the threshold (≥ 2 objects, ≥ 2 sessions) is the binding constraint.
3. **Runtime feedback** (per request): 2xx → success; 400/409 → unmet precondition: requeue once after the other targets (another type may create the missing precondition), refill the body once (e.g. unique-title retry, VAmPI); 401/403/404 → access-boundary note for S6 (`create_denied`), no retry; 5xx other than 502/503 → counted as a failed attempt (500 is no run-control signal, [§11.2](../pipeline/run-control.md)); 429 → handled by `client` (re-send once). Two failed attempts with satisfied preconditions → `unplanted`. [T] workflow S4 step 2; the two-attempt limit mirrors the dependency-refutation rule [T] DR19 ("two independent attempts").
4. **Record the created object** after each 2xx (Q-105): append a `CreatedObject` (below) to `created.jsonl`. S4 sends no read of the object: a GET with an object target is `unknown` until S5 has tested it (Q-77). Whether the object is **planted** is decided by S5's readback. A create of a type with neither an item GET nor a collection GET is not sent and is `unplanted` with reason `not_observable`: nothing can be judged on an object whose existence and state cannot be read (Q-85).
5. **Tenant-requirement check** once per type (workflow S4 step 4), as an **authenticated** actor without a tenant. An anonymous deny on a secured operation is explained by authentication and is not recorded as tenant evidence (Q-62, accepted 2026-12-16).
6. **Dependency feedback**: every producer value that a consumer accepted is appended to `dep_feedback.jsonl`; it counts as `confirmed` once S5's readback shows the same object (Q-105); two failures with satisfied preconditions as a `refuted` candidate. S6 applies them to the frozen graph ([§8](../spec/analyzer.md) "When: only in the build phase"). Within S4 the planner keeps an in-memory overlay so later targets benefit. [T] DR19, DR27. Snapshot pairs are confirmed by S5, which does the readback (Q-105).

**Records** (internal 0.x).

```python
@dataclass(frozen=True)
class CreatedObject:         # one 2xx create; S5 turns it into a BindingObservation (§10.2)
    resource: str; object_id: str; id_param: str | None; create_op: str; producing_event_id: str
    creator_actor: str; creator_session: str; creator_tenant: str | None
    tenant_path_param: str | None; run_tag: str
    parent: str | None; parent_ids: dict[str, str]    # objects above it: path parameter → id (Q-107)
    created_hashes: dict[str, str]    # fields sent at creation only: leaf path → keyed hash (Q-51); the create reply's value when it has one, else the value sent
    reply_hashes: dict[str, str]      # scalars of the create reply → keyed hash; owner or tenant evidence when no read shows it

@dataclass(frozen=True)
class CreateRecipe:          # "working create chain and body template per type" (workflow S4 outputs)
    resource: str; create_op: str; chain: tuple[str, ...]
    body_template: dict; filled_from: dict[str, str]            # field → har | example | enum | response | default
    proven_by: tuple[str, ...]                                   # event ids of successful creates

@dataclass(frozen=True)
class Unplanted:
    operation_id: str; resource: str | None
    reason: str   # no_create_operation | needs_actor | precondition_unmet | out_of_band_value |
                  # create_denied | not_observable | refused_by_send_policy | server_error | budget_exhausted | actor_unavailable |
                  # needs_producer (the parent cannot be created) | parent_not_created
    evidence: tuple[str, ...]
```

**Outputs** (run folder `artifacts/plant/`): `created.jsonl` (one `CreatedObject` per 2xx create), `recipes.json` (`CreateRecipe` per type, read by S5 for sacrificial objects and by S7 for fresh objects), `tenant_checks.json`, `unplanted.json`, `dep_feedback.jsonl`, `plant_report.json` (counts per type and reason). Events in the store as above ([§10.0](../testing-core.md)).

**Send policy and scope** (Q-61, amended 2026-12-26). An operation has the effective tag `create`, so that S4 can send it before S5 has classified anything, when all hold: it is a `POST` on a collection path (S2 kind `create`), the same path has a list read or an item read, it is not an `auth` operation, and it is not in `excluded_operations`. `deps.json` does not decide this: an edge depends on matching field names. A create that a type has on another path is `unplanted` with reason `refused_by_send_policy`. S5 later confirms or overrides it from the footprint; the more restrictive tag wins (Q-19). The plant stage's fixed send rule is {create} ([§10.0](../testing-core.md)). The gateway plays no part in this: it only checks that the request is in scope ([§4](../gateway/README.md)). Evidence: [S] RFC 9110 §9.3.3 (creating a resource is only one of the uses of POST); [P] RESTler ICSE 2019 (A1) executes the producers it infers from the spec, with no prior tagging. Residual risk: a create can also have a side effect beyond creating its object (e.g. a `POST` that resets state and returns an id); [A] based on the assumption that S5's footprint catches it after one occurrence on a disposable target.

**Failure handling.**

| Case | Behaviour |
|---|---|
| no creatable type at all (read-only API) | stage ends `ok`; the report recommends `isolation.mode: read_only` for the next run; S4 never changes the configured mode (Q-86) |
| every create of a type fails | type `unplanted`; S5 skips writes on that type; S6 leaves its bindings `unknown` |
| actor liveness fails | that actor's targets `actor_unavailable`; other actors continue |
| a create changes something outside its own object (another object changed or vanished) | not visible to S4, which sends no reads; S5's footprint of the create catches it and tags it `terminal` (Q-105) |
| stop signal / budget | as [§10.0](../testing-core.md) |

**Tests.** Plants only operations in `select_targets` (a HAR GET is never replayed); `auth` operations never planted; ≥ 2 sessions per actor when the inventory has them; 400 → one requeue then `unplanted`; 401/403 → no retry, recorded `create_denied`; S4 sends no read of a created object; created values stored only as keyed hashes; a type with an item GET but no collection GET is planted; tenant check ignores an anonymous 401 on a secured create (Q-62); `dep_feedback` written for a consumer that accepted a producer id; asks `may_send` before every `client` call (`test_stage_asks_send_policy`); deterministic request order on identical inputs.

**Build order.** (1) `select_targets` + `fill_body` against fixture analyzer artifacts (no traffic); (2) `plant` through a fake `client`; (3) created objects and recipes; (4) tenant check; (5) dep feedback. Done when the custom app and a VAmPI fixture produce `recipes.json` and `created.jsonl` matching the workflow S4 example.
