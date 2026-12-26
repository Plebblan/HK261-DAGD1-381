# 10.2 `inference`: effect classification (S5) [CORE]

[Architecture index](../../architecture_indepth.md)

**Purpose.** Learn, by running each operation on objects created for the purpose, what it does: volatile fields, effect footprints, destructiveness tags, state observations and list visibility. Confirm the objects S4 created and record who owns them (Q-105). Semantics: `workflow.md` S5 (items 1–6), §5.1 public projection, §5.3.1 state variables.

**Evidence for the approach.**
- Effect read back from the affected party's state instead of the write's own response: [P] BACScan (CCS 2025, D1, [R]): the response-similarity oracle is unreliable for modifications; BACScan revisits a status page after the write. Its token insertion is how it finds which page shows the effect, the same role the footprint plays here.
- Re-reading after a write or delete to see its effect: [P] RESTler security checkers (ICST 2020, C1.1, [A]): use-after-free re-GETs a deleted resource; resource-leak checks that a failed create left nothing.
- A method's safety is intent, not guarantee, so GETs are classified by effect too: [S] RFC 9110 §9.2.1; [C] VAmPI `GET /createdb` (workflow S5 item 5).
- Masking fields that change between two identical reads: [C] Autorize's enforcement detector compares fingerprints instead of raw bodies (`related_works.md` E1); [T] DR24.

**Interface sketch.**

```python
# inference/volatility.py
class StableFields: ...                                                    # fields a read may never change, and the tag a change stands for
def compare_reads(first, second, stable) -> ReadComparison: ...            # masked paths, changed stable paths, shape, effect
def list_effect(before, after, own=None, ignored=None, stable=...) -> str | None: ...   # effect seen in two list snapshots

# inference/confirm.py
def observe(readbacks, identifiers, key) -> list[BindingObservation]: ...  # owner and tenant of the confirmed objects of one type

# inference/held_back.py
def held_back(operations, records, ...) -> list[dict]: ...                 # why an operation was not tried

# inference/footprints.py   (existing: normalized_hash, compute_footprint, EffectFootprint)
def snapshot(obj, actor, ctx) -> ReadSnapshot: ...                         # object GET + collection GET (DR26)
def compute_footprint(op, before: ReadSnapshot, after: ReadSnapshot, mask) -> EffectFootprint: ...

# inference/classifier.py   (class UnknownOpClassifier)
def order(operations, declared, suspected) -> list[str]: ...              # read, create, mutate/advance, suspected last
def classify_on_sacrificial(op, recipe, actor, ctx) -> Classification: ...

# inference/tagging.py
def tag_from_footprint(op, fp, liveness, state_vars) -> TagDecision: ...
def write_overlay(decisions, previous=None) -> TagOverlay: ...             # tags.json, versioned, hashed

# inference/visibility.py
def list_projection(list_op, planted_obj, viewer, ctx) -> ProjectionObservation: ...

# inference/stage.py
def stage_infer(ctx) -> StageResult: ...
```

**Inputs.** `artifacts/plant/recipes.json`, `created.jsonl` (S4); analyzer artifacts (state-variable candidates from `fields.json` and OpenAPI enums); configuration (`classification.*`); `Inventory`.

**Procedure** (one pass, in this order; each step's requests are build-phase events):
1. **GET first** (workflow S5 item 1, Q-105). For each GET whose object id is in the path (item reads, and reads with more path after the id): create one throwaway object per type (for a nested type a parent first, in the same sequence, Q-107; types are tested after their parent), take a snapshot of the lists, read twice as the creator, take the snapshot again. S4's objects are never used for this test. Two snapshots are taken first with nothing in between: a list field that differs there changes by itself and is not an effect.
   - **Stable fields** must be equal in both replies and are never masked: the fields sent at creation, the object id, and the ownership, tenant and state fields (workflow S5 item 6). The server often sets the last group itself, so they may not be in the create request. Any other path that differs is volatile → `VolatileMask`.
   - A created field that is missing from the reply is no failure (a password is never returned). Neither is one the server formats differently (`"1.00"` → `1`): the create reply's value is the reference when it has one, and a remaining difference is only noted (`created_value_differs`).
   - **Tag:** both replies 2xx, stable fields equal, lists unchanged → `read`. Otherwise by effect, from the table below. A changed stable field, or a difference in body shape, also gives `baseline_unstable`; a difference in shape alone keeps the tag `read`.
   - **Identifies the object:** the reply also carries the created id or the run tag. A match on any other created value proves nothing (`quantity: 1` fits many objects). The object may be nested in the reply (`{order: {id, user: {email}}}`): the shallowest object with that id is taken, and owner fields are looked for inside it. This is separate from the tag: `/vehicle/{id}/location` can be a `read` without showing the vehicle.
1a. **Confirm S4's objects** (Q-105). Read each object in `created.jsonl` once as its creator, with a GET from step 1 that is `read` and identifies the object, and look it up in the collection if the type has one. **Planted** means at least one of the two finds it (Q-85); then write a `BindingObservation` to `planted.jsonl`; an owner or tenant that no read shows is taken from the create reply (`reply_hashes`). Otherwise the create is `unplanted`, reason `not_observable`. Owner-field rule: a field whose value equals one of the creator's inventory `identifiers`; candidates first from `fields.json` `ownership_bearing`. A field that is only constant per creator is not proof of ownership (Q-104). A field that describes the parent of a nested object is not proof either (Q-107). [A] based on the assumption that an owner field carries an identifier the inventory lists; [C] VAmPI `owner: "alice"` (workflow S4 example). A snapshot pair confirmed here (the item GET returns the created id, the collection lists it) goes to `resource_feedback.jsonl` (Q-72).
1b. **GETs without an object target** (Q-77): each sendable one ([§10.0](../testing-core.md)) runs once as an actor with a session, between collection snapshots of every planted type; any change tags it by effect (stop on surprise as in step 3); no change confirms `read`.
   A nested list carries the parent's id, so it is used for snapshots, confirmation and visibility only after step 1 tagged it `read` (Q-107).
2. **List visibility** (workflow §5.1 "How it is observed"). For a nested type: one parent per creator. For each list operation and each planted type: once as `anonymous` (only where OpenAPI declares it unsecured) and once as another actor; record the keys of the entry carrying the planted id → `ProjectionObservation`. Assigned to S5, as §5.1 says (Q-63, accepted 2026-12-16; the workflow S4 outputs table now points here).
3. **Writes by order** (v0.10 §10.1 step 3): creates (already proven by S4, re-tagged `create` from their footprint), then mutate and advance candidates, then suspected-destructive operations last, one at a time. Each write runs **once** on a **fresh sacrificial object** created from `recipes.json` for that write only; never on S4's objects (those stay for S6 support), seed objects, the actor's own account or shared objects.
   - `before = snapshot(obj)`, send the write, `after = snapshot(obj)`, `fp = compute_footprint(...)`.
   - A write whose footprint changes a state-variable candidate is run once more on a second sacrificial object from a second session, so that state edges reach the ≥ 2 objects, ≥ 2 sessions support of S6 mining (Q-89).
   - Collection entries other than the sacrificial object that changed or vanished → **stop on surprise**: tag `terminal`, liveness check for every actor, abort the stage with `actor_unavailable` if any fails (v0.10 §10.1 step 6).
4. **Tag decision** from the footprint (table below); `write_overlay` → `tags.json` with `tags_hash`.
5. **State observations**: for every changed path that is a state-variable candidate (workflow §5.3.1 a and b), emit `StateObservation(resource, state_var, from, to, operation, role, event_id)`; this is condition (c) of §5.3.1, the confirming one.
6. **Dependency feedback** as in S4 step 6.

**Tag decision table** (`tag_from_footprint`; vocabulary from workflow S5 item 3):

| Observation | Tag | Evidence |
|---|---|---|
| in `excluded_operations` | never run (not in scope, [§3](../allowlist/README.md)); stays `unknown` | [T] owner ruling 2026-12-16 |
| safe method, no change after masking | `read` | [S] RFC 9110 §9.2.1 |
| new entry in the collection, or new id readable by its creator | `create` | [T] DR26 footprint |
| only the sacrificial object is gone (object GET 404 afterwards, or it left every list) or taken over (its owner or tenant field changed) | `terminal_planted` (Q-83) | [P] RESTler use-after-free (C1.1) |
| a state-variable candidate changed | `advance` | [T] workflow §5.3.2 |
| other non-volatile paths changed | `mutate` | [T] DR25 |
| liveness of the calling actor fails afterwards, or session or credential fields changed | `session_affecting` | [T] workflow S5 item 3 |
| change outside the sacrificial object | `terminal` + stage abort | [T] v0.10 §10.1 step 6 |
| 2xx, no change anywhere | `unknown`: the write was either refused silently or its effect cannot be seen with the reads the system knows (Q-64, owner ruling 2026-12-16). Cost: probes never send `unknown`, so F2 and F3-W probes on such operations are `skipped_by_config` and counted in the report | [T] Q-64 |
| non-2xx, or not run (refused, budget, no creatable target) | `unknown` (treated as destructive) with the reason | [T] DR21 |

Precedence when several rows match: the most restrictive (`terminal` > `session_affecting` > `terminal_planted` > `advance` > `mutate` > `create` > `read`), as in the send policy's conflict rule. [T] Q-19.

**HAR trust levels per operation** (moved from v0.10 §10.4; thresholds unchanged): high = ≥ 2 observations from two sessions or actors with consistent response shape, or one observation plus runtime confirmation; medium = one observation plus successful planting; low = spec only. A spec-only operation that S5 ran with a complete footprint is **medium** (runtime evidence alone, Q-84; [P] RESTler ICSE 2019 and EvoMaster test from the spec with runtime feedback). Operations still low (S5 could not run them) keep the tag `unknown` and their write verdicts go to `needs_review`. Counts per level are reported. Thresholds are tuned on development apps only and frozen before held-out runs (Q-10). [T] DR24, Q-9.

**No creatable target** (v0.10 §10.1 step 5): an operation with no object it could run on is skipped and reported in `held_back` as `no_own_object` (Q-18, Q-105). GETs without an object target follow step 1b and [§10.0](../testing-core.md) (Q-77): `/me` is sent as the identity read; [C] VAmPI's unauthenticated `GET /createdb` matches a destructive token and is not sent unless listed in `classification.safe_gets`. Suspected tags come from method and name tokens (`classification.suspected_destructive_tokens`, [§12](../configuration.md)); they order the work and never skip an operation by themselves, **except** a GET without an object target (Q-77).

**Held-back operations** (Q-105). Every operation of the spec ends in exactly one of: `tags.json`, `infer_report.unverified` (sent, but no usable answer; with the status), or `infer_report.held_back` as `{operation_id, method, route, reason}`. The first reason that applies is used:

| Reason | Meaning |
|---|---|
| `excluded` | in `excluded_operations` |
| `auth_operation` | the login or refresh operation: sent by the session module only, never classified |
| `unmapped` | S2 could not assign it to a type |
| `read_only_mode` | `isolation.mode: read_only` forbids the write, or the create the read needs |
| `writes_not_classified` | a write, while step 3 is not built |
| `risky_name` | a GET without an object target whose name matches a destructive token and is not in `classification.safe_gets` |
| `object_ref_not_fillable` | the object id is in the query, header or body (Q-77) |
| `actor_unavailable`, `budget_exhausted`, `stopped` | the run could not reach it |
| `no_own_object` | no object of its type could be created |
| `needs_other_ids` | the path also needs the id of another object |

S9 copies the list and a count per reason into `summary.json` (`held_back`, `held_back_by_reason`), S5 ends with one console line (`held back: ...`), and S5 alone adds the number of held-back operations to the run counter `skipped_by_config`, so none is counted twice.

**Send rule.** The classify stage's fixed set lets it send `unknown` operations (writes, and GETs with an object target), always on a throwaway object of its own; probes never send `unknown` (DR21, DR44, [§10.0](../testing-core.md)). The gateway reads no tags.

**Record** (internal 0.x).

```python
@dataclass(frozen=True)
class BindingObservation:    # one confirmed object; moved here from S4 (Q-105)
    resource: str; object_id: str; producing_event_id: str
    creator_actor: str; creator_session: str
    owner_field: str | None; owner_value_hash: str | None     # keyed hash (Q-51), never the raw value
    tenant_field: str | None; tenant_path_param: str | None; instance_tenant: str | None
    parent: str | None; parent_ids: dict[str, str]            # objects above it (Q-107)
    readback_event_ids: tuple[str, ...]
```

**Records and outputs** (`artifacts/infer/`): `planted.jsonl` (one `BindingObservation` per confirmed object), `unplanted.json` (created but not found; S9 merges it with S4's), `volatile_masks.json` (per operation: masked paths, `baseline_unstable`), `footprints.jsonl` (`EffectFootprint` + `before/after` event ids), `tags.json` (overlay: `{version, tags_hash, tags: {operation_id: {tag, source: learned, evidence, trust_level}}, conflicts}`), `state_observations.jsonl`, `projections.jsonl`, `dep_feedback.jsonl`, `resource_feedback.jsonl` (an action's affected type from its footprint, Q-72), `infer_report.json`. Events record the allowlist hash and the tags hash they ran under (Q-19).

**Accepted risk** (v0.10 §10.1): irreversible effects outside object state (counters, e-mails) are possible; the target environment is authorized and disposable. Objects touched with an observed effect are never reused (`fresh_objects`); no reset is assumed (DR11).

**Failure handling.**

| Case | Behaviour |
|---|---|
| no recipe for the type of an operation's target | not run, tag `unknown`, held back as `no_own_object` |
| a targeted GET answers non-2xx | tag `unknown`, listed in `unverified` with the status; if the first read worked and the object is then gone, `terminal_planted` |
| snapshot GET missing for a type | footprint uses the collection only (E2-grade); if neither exists, tag `unknown`, reason `no_readback` |
| surprise (change outside the object) | as step 3; stage aborts only when liveness fails |
| `baseline_unstable` | recorded; S6 copies it; S8 sends that operation's write verdicts to `needs_review` |
| stop / budget | as [§10.0](../testing-core.md); operations not reached stay `unknown` |

**Tests.** `test_unknown_ops_on_sacrificial` ([§14](../boundary-tests.md)); GET-first masks a timestamp but never a created field or `owner`/`tenant`/`status`; a GET that deletes another object is `terminal`, one that deletes its own is `terminal_planted`; a missing or reformatted created value does not fail a read; an owner shown only by the item read is observed; every operation has a result or a `held_back` reason; ordering puts suspected-destructive last; a fixture write that deletes a neighbour object aborts with `actor_unavailable` when liveness fails; `tags.json` hash changes, allowlist hash does not (`test_tags_not_in_allowlist`); precedence picks `terminal` over `mutate`; `createdb`-like GET not sent (destructive token, not in `classification.safe_gets`, Q-77); a collection GET without a destructive name is sent once and tagged `read` when no snapshot changes; projection = keys of the entry carrying the planted id; asks `may_send` with scope `classify`.

**Build order.** (1) `normalized_hash` and `compute_footprint` (pure, existing stubs); (2) two reads with stable fields and list snapshots, confirm step, `held_back` (Q-105; done); (3) `tag_from_footprint` + overlay (pure, table-driven); (4) `classify_on_sacrificial` through a fake `client`; (5) projections and state observations. Done when the custom app's operations all carry a learned or declared tag and crAPI-shaped fixtures give the `advance` edge of workflow S4's second example.
