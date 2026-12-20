# HK261-381 — apps fixed and run

Base: pipeline `main` at `ac7479c`. All changes in `all-fixes.patch`. Nothing pushed.
Apply: `git checkout -b apps-fixed ac7479c && git apply all-fixes.patch && pip install -e ".[lab,test]"`.
Tests after patch: 483 passed, 8 failed (the same 8 that fail on clean `main`), 1 skipped.

## What the patch fixes

**Pipeline stages (what unblocked TenantDesk/ShopFlow):**
1. S4 `inference/tags.py` — a create S2 recognises may be sent even when the spec has no response schema (the main planting blocker).
2. S2 `spec/analyzer/deps.py` — HAR links match `1001` with `"1001"`, only between ids of the same type (user 7 ≠ report 7).
3. S4/S6 `planting/targets.py`, `model/assemble.py` — the ownership guess ignores the object's own id and the tenant field.
4. S6/S8 — a role that lists every object in its tenant has its reads sent to `needs_review` (`implicit_allowance`), not reported as a violation.
5. S7 `probes/stage.py` — F2 probes send a permitted baseline first (S8 dropped them all before), and F2 covers reads with no object id.
6. S8 `oracle/*` — F2 compares the permitted actor's response; the registry is keyed by (type, id). (A real F2 violation used to crash S8.)
7. Session `session/manager.py` — a login response that already carries the actor's id counts as liveness proof, so apps with no `/current-user` endpoint (custom lab, crAPI) get live sessions.
8. Config — `config/custom/inventory.yaml` replaced (see below); ShopFlow tenant names corrected; `exrex` declared.

**Inventories** (`inventory/<app>/`): the lab inventories plus role rules from each app's access policy. The custom one replaces a broken repo file.

## Results

| App | flaws off | flaws on | notes |
|---|---|---|---|
| TenantDesk | 0 violations | **10 violations** (TD-01 ×8, TD-09 ×2) | 20–25 needs_review; same both runs |
| ShopFlow | 0 violations | **7 violations** (SF-01 ×2, SF-08 ×5) | 6 needs_review |
| custom | 0 violations | 0 violations | plants 60 objects, sends 66 probes, but on the **generic** CRUD surface only; see below |

TenantDesk/ShopFlow: with the default repo inventories only TD-01/SF-01 are found; the role-rule inventories here add TD-09/SF-08 (declared rules — label them as such in the report). Full exports in `runs/`.

## custom and crAPI still find 0 real flaws — same root cause

The patch makes custom **run** (the stale inventory and the liveness blocker are fixed, so it now plants 60 objects and probes 66), but it finds none of the 30 lab flaws, and the generic verdicts it does raise (32 `needs_review`) are identical flaws-on and flaws-off, so they are not real violations.

Root cause, confirmed in code: **`seed_objects` in the inventory is dead config.** `src/inventory/loader.py` parses `seed_objects` (and the `resources:` block) into the inventory model, but **no stage reads it** — planting, the model, the probe planner and the oracle all ignore it. So any app whose attack objects are pre-seeded with no create route can never be probed:
- **custom** — the whole `/lab/v1/resources/{id}` surface (20 of 30 flaws) is seeded, no POST. The pipeline only probes objects it plants itself, so it reaches only the generic customers/products/orders CRUD, where no flaw was planted.
- **crAPI** — same shape. The `seed_objects` your inventory declares (vehicle 4, order 12, …, all owned by `owner_a`) are ignored, so cross-account BOLA on them is never tested. On top of that, `user_b` logs in 401 (next section), so there is no attacker session at all.

### The missing wire (next code task)

To make seeded-object BOLA testable, `seed_objects` has to reach the probe planner as targets. The minimal path:
1. In `src/planting/stage.py`, after planting, turn each `inventory.seed_objects` entry into a planted binding row (same shape as `BindingObservation`): `resource` = the model type that owns the item GET, `object_id` = the seed id, `creator_actor` = the declared `owner`, tenant from that actor, and an `owner_field`/`leaf_hashes` so `build_bindings` forms the ownership rule. Write these into `plant/planted.jsonl` alongside the real planted objects.
2. Add a declared `object_bindings` entry (via `business_rules`) for each seeded type so `build_bindings` emits a strong `user` binding and `generate_probes` produces F1/F4 cases — this half already works; only step 1 is missing.
3. Check two things per seeded type: the model op for the item GET actually has an `item_param` (custom's `/lab/v1/resources/{resource_id}` currently resolves to a type with `item_get: None`, so S2's type→op linking needs to cover it), and the seed `resource` name matches that type name.

This is a model-level feature (ownership tier, oracle expectations, the frozen-model contract), not a one-line fix — it should be designed and tested against ground truth, not rushed.

## crAPI `user_b` login_refused 401

`user_b` (haha@haha.com / Password123!) is **not** a crAPI-seeded user — the HAR shows it was created by a `signup` call during recording. A fresh `docker compose` starts with only crAPI's default users (test@example.com works, which is why `owner_a` is fine). So before the run, create the account once:

```
curl -k -X POST https://127.0.0.1:8443/identity/api/auth/signup \
  -H 'Content-Type: application/json' \
  --data '{"name":"hahaha","email":"haha@haha.com","number":"0123456789","password":"Password123!"}'
```

Then `user_b` logs in and a second live session exists — necessary for any cross-account BOLA, though the seeded-object wiring above is still needed for crAPI to probe `owner_a`'s objects.

## Files
- `all-fixes.patch` — all code + config changes, 15 new regression tests.
- `inventory/<app>/inventory.yaml` — corrected inventories with role rules.
- `har/` — the three HARs, `record_lab_har.py`, `record_custom_har.py`, `launch_custom.py` (runs custom on in-memory Mongo, no Docker), `custom_openapi.json`.
- `runs/` — exports for each run.
