# 8. `spec/analyzer` (L2) [CORE, next]

[Architecture index](../../architecture_indepth.md)

All stages read the `NormalizedSpec` and imported events only. They read no policy or ground truth. Output is deterministic (stable ordering and IDs). Heuristic lists and ranking weights are frozen on development apps before any held-out run.

| Stage | Artifact | Content |
|---|---|---|
| a. Operation inventory | `operations.json` | operation, auth requirement, params, schema refs, class `auth` vs `business`, `observed_in_har` |
| b. Field classifier | `fields.json` | per resource schema: `user_writable`, `server_controlled`, `ownership_bearing`, `sensitive_candidate`, each with its signals; also the mass-assignment candidate list |
| c. Dependency graph | `deps.json` | edges `producer.op.field → consumer.op.param`, `source` (`openapi_link`, `name_type`, `har_observed`), `confidence` |
| d. Flows and prefix chains | `flows.json` | observed flows from HAR (deduplicated by operation sequence); no tool-side declared workflows (DR30 amended); plus `prefix(op)`, computed on demand: the shortest dependency-satisfying chain that reaches an operation, preferring higher-tier edges, deterministic tie-breaks (DR30) |
| e. Resource map | `resources.json` | per resource **type** (collection path segment merged with the schema the operations return); per operation its `kind` (`create`, `item_read`, `item_write`, `item_delete`, `collection_read`, `action`), target type and **`object_ref`** `{name, in: path|query|body|header, pointer, basis}` (Q-102): a route ending in a parameter gives `in: path`; otherwise the single required input named in the inventory `id_params`, else the single required id-named input fed by an id leaf in `deps.json`, else the single required id-named input, and the kind follows the method (e.g. [C] crAPI `get_report_byID` `?report_id=` → `item_read`, `return_order?order_id=` → `action`); several or no candidates → `unmapped_object_refs`; `target_inputs` lists the id-named or `deps.json`-fed query and header parameters (Q-77); `item_param` stays as the alias of a path `object_ref`; the **snapshot pair** per type (item GET + collection GET on the same collection path); the **identity read** if detected (authenticated GET, no path parameter, response carries the caller's identifier); unmapped operations listed, never guessed. **Nested types** (Q-107, `routes.py`): a nested path that has `POST` and `GET`, or that a longer path continues with the child's id, is its own type with `parent` and `parent_param`; its list read keeps the parent's type and id and appears in the child's `collection_reads`; a tenant parameter in front is a scope, not a parent. **Id links** (Q-106, `id_refs.py`): `id_refs {name, in, path, type, basis}` per operation for ids in the query, header or body, and `unlinked_ids` for those with no type or several. Inventory `resources` entries (INVENTORY.md §4.1) take precedence over inferred mappings for the operations they name; every mapping records `source: inventory | spec | har` (Q-72 amended 2026-12-18). S4 and S5 add runtime facts to `resource_feedback.jsonl`, never to this file; S6 merges both (Q-72, DR46) |
| f. Object traces | `traces.json` | one trace per (object id, session) from imported HAR: the object id is followed through `deps.json` id flow; each call carries the state-variable values last seen for that object before it (from the latest response that carried them); calls whose before-state was never seen are kept but marked `pre_state: unknown` and excluded from `allowed_from` mining. Input to S6 F5 mining (Q-89). [P] Synoptic FSE 2011 (per-execution traces); [P] BLOCK ACSAC 2011 (per-session request/response traces) |

**Order:** b runs last, because it needs the resource types from e.

**F3 candidates** (`f3_candidates.json`): ranked candidate list for F3-W and F3-R probes (workflow §4 S2). HAR fields, undeclared fields, write-only asymmetry and cross-actor differences only rank candidates; they never define the allowed field set (D8).

**Field-classification signals** (workflow S2): response-only fields; `readOnly`/`writeOnly`; undeclared fields seen in HAR; `additionalProperties` open; name patterns (on the name in snake_case: `*admin*`, `*role*`, `*tenant*`, `*owner*`, `*user_id*`, `*userid*`, `price`, `balance`, `status`, `verified`, `discount*`, `*_internal`; Q-103); per-actor presence differences; write-only asymmetry.

**Dependency edges are planning hints (DR19).** They decide which sequences the system tries, not what counts as a violation, so they may be pruned or re-ranked automatically. Normative rules (ownership, policy, state transitions) still need probe evidence or a human.

| Tier | Evidence |
|---|---|
| spec | declared in the spec (OpenAPI `links`) or a typed-schema match; a plain name and type match is recorded as `basis: name_type` (weak) |
| har | observed in HAR: the response value later appears in a request, same session, correct order; the observation count is kept |
| confirmed | runtime-confirmed: the consumer accepted the producer's value and a readback shows the same object |
| refuted | rejected by runtime feedback |

Order: confirmed, then har, then spec; ties broken by observation count and basis (DR27).

- **Tune:** a confirmation raises the tier; flows are ordered and budgeted by their lowest edge tier, highest first.
- **Prune:** an edge becomes `refuted` after two independent attempts with satisfied preconditions fail with not-found or validation errors on that parameter. 400/409 (unmet precondition) and 401/403 (actor lacks access) are inconclusive, not refutations.
- **When:** only in the build phase (HAR analysis in S2, runtime feedback in S4 and S5). The graph is frozen at S6; probes never update it. The resource map follows the same rule: S2 writes `resources.json`, S4 and S5 append `resource_feedback.jsonl` (snapshot pair confirmed; an action's affected type from its footprint), S6 merges (Q-72).
- **Audit:** refuted edges stay in `deps.json` with a reason and are retested in the next run. The report lists pruned edges and the flows lost, because over-pruning causes false negatives.

A bare `id` gives a `name_type` edge only between operations on the same collection (Q-106).

Tests: recursive schema stays finite; cycles handled; identical inputs give identical bytes; HAR edge beats a name-match edge; prefix chains are deterministic; observed flows are deduplicated.

Planning: stage a is mostly the loader plus a classifier; start with c (highest dependency on `ingest`), then b, then d.
