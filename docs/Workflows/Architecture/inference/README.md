# 10.2 `inference`: effect classification (S5) [CORE]

[Architecture index](../../architecture_indepth.md)

**Purpose.** Learn, by running each operation once on objects created for the purpose, what it does: volatile fields, effect footprints, destructiveness tags, state observations and list visibility. Semantics: `workflow.md` S5 (items 1–6), §5.1 public projection, §5.3.1 state variables.

**Evidence for the approach.**
- Effect read back from the affected party's state instead of the write's own response: [P] BACScan (CCS 2025, D1, [R]): the response-similarity oracle is unreliable for modifications; BACScan revisits a status page after the write. Its token insertion is how it finds which page shows the effect, the same role the footprint plays here.
- Re-reading after a write or delete to see its effect: [P] RESTler security checkers (ICST 2020, C1.1, [A]): use-after-free re-GETs a deleted resource; resource-leak checks that a failed create left nothing.
- A method's safety is intent, not guarantee, so GETs are classified by effect too: [S] RFC 9110 §9.2.1; [C] VAmPI `GET /createdb` (workflow S5 item 5).
- Masking fields that change between two identical reads: [C] Autorize's enforcement detector compares fingerprints instead of raw bodies (`related_works.md` E1); [T] DR24.

**Interface sketch.**

```python
# inference/volatility.py
def two_read_mask(get_op, obj, actor, ctx) -> VolatileMask: ...           # GET twice as owner; differing paths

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

**Inputs.** `artifacts/plant/recipes.json`, `planted.jsonl` (S4); analyzer artifacts (state-variable candidates from `fields.json` and OpenAPI enums); configuration (`classification.*`); `Inventory`.

**Procedure** (one pass, in this order; each step's requests are build-phase events):
1. **GET first** (workflow S5 item 1). For each GET with an object target and each planted type: two reads as the owner → `VolatileMask`. A path that differs is volatile, unless it is an ownership, tenant or state field (never masked, workflow S5 item 6); such a difference, or a difference in body shape, gives `baseline_unstable` for the operation. A GET whose second read differs in a non-volatile way after masking has a side effect and is classified by effect like a write.
1b. **GETs without an object target** (Q-77): each sendable one ([§10.0](../testing-core.md)) runs once as an actor with a session, between collection snapshots of every planted type; any change tags it by effect (stop on surprise as in step 3); no change confirms `read`.
2. **List visibility** (workflow §5.1 "How it is observed"). For each list operation and each planted type: once as `anonymous` (only where OpenAPI declares it unsecured) and once as another actor; record the keys of the entry carrying the planted id → `ProjectionObservation`. Assigned to S5, as §5.1 says (Q-63, accepted 2026-12-16; the workflow S4 outputs table now points here).
3. **Writes by order** (v0.10 §10.1 step 3): creates (already proven by S4, re-tagged `create` from their footprint), then mutate and advance candidates, then suspected-destructive operations last, one at a time. Each write runs **once** on a **fresh sacrificial object** created from `recipes.json` for that write only; never on S4's planted objects (those stay for S6 support), seed objects, the actor's own account or shared objects.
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

**No creatable target** (v0.10 §10.1 step 5): a **write** with no object it could run on is skipped and reported `skipped_by_config` (Q-18). GETs without an object target follow step 1b and [§10.0](../testing-core.md) (Q-77): `/me` is sent as the identity read; [C] VAmPI's unauthenticated `GET /createdb` matches a destructive token and is not sent unless listed in `classification.safe_gets`. Suspected tags come from method and name tokens (`classification.suspected_destructive_tokens`, [§12](../configuration.md)); they order the work and never skip an operation by themselves, **except** a GET without an object target (Q-77).

**Send rule.** The classify stage's fixed set lets it send `unknown` writes, always on a sacrificial object; probes never send `unknown` (DR21, DR44, [§10.0](../testing-core.md)). The gateway reads no tags.

**Records and outputs** (`artifacts/infer/`): `volatile_masks.json` (per operation: masked paths, `baseline_unstable`), `footprints.jsonl` (`EffectFootprint` + `before/after` event ids), `tags.json` (overlay: `{version, tags_hash, tags: {operation_id: {tag, source: learned, evidence, trust_level}}, conflicts}`), `state_observations.jsonl`, `projections.jsonl`, `dep_feedback.jsonl`, `resource_feedback.jsonl` (an action's affected type from its footprint, Q-72), `infer_report.json`. Events record the allowlist hash and the tags hash they ran under (Q-19).

**Accepted risk** (v0.10 §10.1): irreversible effects outside object state (counters, e-mails) are possible; the target environment is authorized and disposable. Objects touched with an observed effect are never reused (`fresh_objects`); no reset is assumed (DR11).

**Failure handling.**

| Case | Behaviour |
|---|---|
| no recipe for the type of a write's target | write not run, tag `unknown`, reason `no_sacrificial_object` |
| snapshot GET missing for a type | footprint uses the collection only (E2-grade); if neither exists, tag `unknown`, reason `no_readback` |
| surprise (change outside the object) | as step 3; stage aborts only when liveness fails |
| `baseline_unstable` | recorded; S6 copies it; S8 sends that operation's write verdicts to `needs_review` |
| stop / budget | as [§10.0](../testing-core.md); operations not reached stay `unknown` |

**Tests.** `test_unknown_ops_on_sacrificial` ([§14](../boundary-tests.md)); GET-first masks a timestamp but never `owner`/`tenant`/`status`; ordering puts suspected-destructive last; a fixture write that deletes a neighbour object aborts with `actor_unavailable` when liveness fails; `tags.json` hash changes, allowlist hash does not (`test_tags_not_in_allowlist`); precedence picks `terminal` over `mutate`; `createdb`-like GET not sent (destructive token, not in `classification.safe_gets`, Q-77); a collection GET without a destructive name is sent once and tagged `read` when no snapshot changes; projection = keys of the entry carrying the planted id; asks `may_send` with scope `classify`.

**Build order.** (1) `normalized_hash` and `compute_footprint` (pure, existing stubs); (2) `two_read_mask`; (3) `tag_from_footprint` + overlay (pure, table-driven); (4) `classify_on_sacrificial` through a fake `client`; (5) projections and state observations. Done when the custom app's operations all carry a learned or declared tag and crAPI-shaped fixtures give the `advance` edge of workflow S4's second example.
