# Stateful Web/API Authorization Testing: System Workflow (v0.5)

Status: living document. v0.10 (2026-12-18) applies DR50 (design-gap Block 5): replay files, review-queue format, baselines outside the system; the review write-back loop and automatic replay are pending (Q-92 to Q-97). v0.9 (2026-12-18) applies DR49 (design-gap Block 4): scoped lists give the strong tier, no `medium` tier or `probed` status, inventory always wins, F5 mining from HAR traces confirmed in S5, source-state paths (Q-87 to Q-91). v0.8 (2026-12-18) applies DR48 (design-gap Block 3): `terminal_planted`, runtime trust for spec-only operations, plant success needs a readback, `read_only` sends no writes (Q-83 to Q-86). v0.7 (2026-12-18) applies DR47 (design-gap Block 2): session handling, liveness by identity read, `hosts` not scope, `seed_id` default (Q-78 to Q-82). v0.6 (2026-12-18) applies DR46 (design-gap Block 1): resource map `resources.json`, actor context, label-fallback binding, two-tier E1, GETs without an object target (Q-72 to Q-77). v0.5 (2026-12-15) applies DR44: the gateway checks scope and the allowlist only; destructiveness and approval are decided by the stage before sending. v0.4 (2026-12-14) applies the owner's rulings of 2026-12-14: case examples come from public applications instead of the project's lab apps, no reset switch is assumed (DR11), imported HAR seeds the crawler (DR38), `valid_request` (Q-39) and the crawler unsafe-method guard (DR37) are accepted, and S4 gets a worked example. v0.3 (2026-12-13) applies the owner's rulings on `lint_against`, the restoration trigger and crawler scope. v0.2 was rewritten on 2026-12-13 to conform to the frozen `docs/Taxonomy/families.yaml`, which is the permanent base: where this file and families.yaml disagree, families.yaml wins and this file is the bug. It supersedes v0.1 and applies the pending amendments listed in `decisions.md` §5.

Companion documents: `Architecture.md` (structure), `architecture_indepth.md` (index of module internals and contracts, one folder per module under `Architecture/`), `decisions.md` (decision log, rationale, problems). This file holds the workflow semantics: stages, oracle inputs, probe templates, verdict rules and evidence.

**Tags.** **[CORE]** needed for the Phase 1 deliverable · **[OPTIONAL]** if time allows; the design must not depend on it. Deferred and dropped modules are not described here; see `decisions.md` §1.1.

**Evidence labels** (project rule: every decision names its support; trust order is research paper > case example > assumption):

| Label | Meaning |
|---|---|
| **[P]** | research paper (entries in `docs/related_works.md`) |
| **[S]** | specification or standard (RFC, OpenAPI); ranked with [P] (decided 2026-12-13) |
| **[C]** | case example from a public application: OWASP crAPI, VAmPI or OWASP Juice Shop (facts checked against their official repositories on 2026-12-14: crAPI `openapi-spec/crapi-openapi-spec.json` and `docs/challenges.md`; VAmPI `openapi_specs/openapi3.yml` and README; Juice Shop `data/static/challenges.yml`), or another public application whose behaviour is documented. The project's lab apps are not used as case examples (owner ruling 2026-12-14). Anything not confirmed is labelled [A] |
| **[A]** | assumption, always written as "based on the assumption that ..." |
| **[T]** | team decision already recorded (`families.yaml` D1–D8, `decisions.md` DR/Q ids) |

---

## 1. Inputs

The system accepts exactly three inputs. Everything else is inferred or discovered, and carries provenance until probed or confirmed by a human. [T] project scope; `Architecture.md` §1.

| Input | Format | Provides | Never provides |
|---|---|---|---|
| OpenAPI document | JSON/YAML, 3.x | operations, parameters, request and response schemas, `readOnly`/`writeOnly`, security requirements, declared responses, examples | ownership, roles beyond declared security, business rules, valid transitions |
| HAR traffic | HAR 1.2 from external capture (Burp, ZAP, DevTools, the lab recorder) | discovery and seeds only (principle 8), including the crawler's start pages (S1b, DR38) | any rule: not the allowed field set, ownership, permissions or transitions |
| Inventory | `inventory.yaml`, where available | hosts (HAR attribution and login only, never scope); actors with sessions, role and tenant (optional); optional `business_rules` hints (object bindings, role-to-operation lists, field policy, safe-status overrides, partial state rules) | nothing it does not declare; unlisted means unknown unless declared exhaustive |

- **Inventory is tester-authored.** No LLM runs during a test run. [T] DR31.
- **Policy source of a run** is derived: no `business_rules` → `inferred`; present → `hybrid`; recorded with `hints_hash`. [T] Q-21.
- **The crawler is not an input.** When enabled, it is a system stage (S1b, run after ingest so that imported HAR can seed it) whose traffic the system itself originates; its field-access trace is a D8 source. A `_fieldAccess` extension found in an imported HAR is ignored. [T] DR23; Joichiro 2026-12-13.
- **No reset switch is assumed.** Phase 1 assumes the target offers no way to restore its state, so tool-created objects stay behind, tagged (§9); a `state_restoration` key is rejected at config validation, so no run silently counts on cleanup. [T] DR11 (owner ruling 2026-12-14). [C] Public apps differ: VAmPI ships an unauthenticated `GET /createdb` ("Creates and populates the database with dummy data"), while crAPI's OpenAPI document declares no state-reset operation (its only `reset` path is `/identity/api/v2/user/reset-password`). A reset cannot be assumed in general, and where one exists it can look like an ordinary GET (S5 note).

---

## 2. Principles

1. **Two kinds of state machine, never mixed.** The ground-truth model lives with the lab and only scores results; it is never a tool input. The inferred model is built by the tool, with provenance and status on every element. Inventory hints are allowed input and are recorded through `hints_hash`. [T] DR16, DR31.
2. **Observed is not normative.** An observation can propose a rule, never promote it. Promotion needs probe evidence or human confirmation. [T]; [P] Xu & Stoller 2014 (logs are only a lower bound on entitlements and may contain grants that should not exist).
3. **Build phase and probe phase are separate.** The model is assembled and frozen at S6; probes never update it. [T]
4. **A violation needs effect evidence**, not a status code: data of the target object or of a disallowed field in the response (reads), or an observed state change (writes, deletes, transitions). [T] D6.
5. **Unknown is not deny.** No expectation means `needs_review`. [T] D6.
6. **Everything the system sends passes the safety path** (`client`: normalize, decide, admission, write-ahead, send, response commit; egress guard; budgets; kill switch; audit). The design does not depend on resetting the target. [T] DR13, DR18, DR11, DR29.
7. **Phase 1 is deterministic.** Test generation is template mutation from the taxonomy; no fuzzing, no ML. Same inputs give the same suite. [T]
8. **HAR is a discovery and seed input, never policy truth.** Every HAR is parsed defensively (size limits, no execution). Neither its requests nor its responses define what is allowed: not the allowed field set (D8), not ownership, not permissions, not valid transitions. HAR is used to discover:
   - undocumented endpoints, parameters and fields (fields seen only in HAR become F3 candidates);
   - where object IDs come from (producer-to-consumer ID flow, `object_id_origin`);
   - the observed order of calls per actor, used as the observed state graph and the starting point for F5 probes;
   - seeds for planting and probes (real, valid request templates per actor).

   Anything learned from HAR enters the model as `inferred` and needs probe evidence or human confirmation before it is treated as a rule. [T] D8; Joichiro 2026-12-13.
9. **Isolation beats ordering.** Every probe sequence works on fresh objects it creates itself; after a probe with observed effect, the object is re-planted, never reused. Each run records `isolation_mode`. [T] DR21, DR11.

---

## 3. Pipeline

```
 openapi ───┐
 *.har ─────┼─▶ S1 ingest + inventory ─▶ S1b crawl (optional; HAR page seeds) ─▶ S2 analyze ─▶ S3 allowlist
 inventory ─┘                                                                                    │
                                                                      ┌──────────────────────────┘
                                                                      ▼
 S4 plant ─▶ S5 infer/classify ─▶ S6 assemble oracle inputs + freeze model_vN
                                                                      │
                                                                      ▼
                                   S7 probe ─▶ S8 oracle ─▶ S9 report / review queue
```

| Stage | Traffic | Reads | Writes | Tag |
|---|---|---|---|---|
| S1 ingest | no | HAR, inventory | events `origin=import`, actor map, ingest report, crawler seed list (`crawl_seeds.json`) | CORE |
| S1b crawl | yes, `client` scope-only profile | config, inventory, `crawl_seeds.json` | events `origin=crawler`, field-access trace | OPTIONAL (`crawler.enabled`) |
| S2 analyze | no | spec, events | `operations`, `fields`, `deps`, `flows`, `f3_candidates` | CORE |
| S3 allowlist | no | spec, `config.yaml` | `allowlist.generated.json` | CORE |
| S4 plant | yes | flows, allowlist | created objects, create recipes | CORE |
| S5 infer/classify | yes | created objects | planted objects with binding observations, footprints, `tags.json`, state observations, volatile-field masks | CORE |
| S6 assemble + freeze | no | S1–S5 outputs (crawler included), inventory | `model_vN` (oracle inputs), review queue of mined constraints | CORE |
| S7 probe | yes | `model_vN` | evidence events, run-scoped object registry | CORE |
| S8 oracle | no | `model_vN`, evidence, registry | findings | CORE |
| S9 report | no | findings | review queue, exports | CORE |

Stages never call each other; they communicate through the store and the run folder. Traffic stages refuse to start without an allowlist, an active egress guard and a configured isolation mode. [T] `Architecture/pipeline/README.md` (in-depth §11).

---

## 4. Stage details

### S1 Ingest [CORE]
Defensive HAR parse; map each entry to an `operation_id` by template match (undocumented → null); attribute the actor from inventory identifiers (fallback: one actor per file); reject files with lab headers; hash, redact, store (`origin=import`, `gateway_verdict=imported`). `_fieldAccess` extensions in imported HAR are dropped and counted as `ignored_extension`. Reports HAR coverage (operations, parameters, actors). When the crawler is enabled, also writes the crawler seed list `crawl_seeds.json` (S1b guards). [T] DR9, Q-5, D8, DR38.

### S1b Crawl [OPTIONAL] (runs after S1)
Headless browser per actor; every browser request is fulfilled through `client`, so the crawler never opens its own connection. Produces events `origin=crawler` and the **field-access trace** (per actor, route and endpoint, which response properties the page reads; `bulk_access` when a whole object is spread, assigned or stringified). The trace is written as a run artifact (`field_access.json`) next to the crawler events; it does not pass through S1 ingest, which drops `_fieldAccess` from imported HAR. A HAR export of the crawl may still be produced for people to read. Crawler events are capture evidence, never probe evidence. [T] DR23, Q-28.

**Scope rule: host-only, with a guard on state-changing methods** (Joichiro 2026-12-13; guard DR37 accepted 2026-12-14).
- *Every crawler request* is checked against host and port only (`scope_only` profile): the operation allowlist is built from the OpenAPI document, and the crawler also loads pages, scripts and assets that are not API operations. Redirect hops, kill switch, audit and crawler budgets still apply.
- *Safe methods* (GET, HEAD, OPTIONS) need nothing more. [S] RFC 9110 §9.2.1 defines these as safe (no intended state change).
- *Unsafe methods* (POST, PUT, PATCH, DELETE, anything else) stay host-only for the path, but also: (a) count against a separate `crawler.budgets.max_unsafe_requests`; (b) are blocked when the path or form action matches the destructive-token list already used for classification (`logout, delete, remove, reset, password, credential, token, role, deactivate, cancel, ...`); (c) are blocked outright when `crawler.unsafe_methods: block`. The default is `allow`, because the crawler must submit forms to reach the pages whose field access F3-R needs.
- Evidence: [P] EvoCrawl (NDSS 2025) reports 5× more successful form submissions and +59 % code coverage from crawling that actually submits forms, so blocking every write would starve the field-access trace; [P] BACScan (CCS 2025) and Black Widow (S&P 2021) also crawl with state-changing requests. [A] The guard is based on the assumption that dedicated crawl identities, a separate write budget and the destructive-token list keep crawler writes within what an authorized, disposable test environment can absorb; it does not stop every harmful write (a form posting to an innocuous path can still change state). [A] Blocking logout-like paths is based on the assumption that a crawl which logs itself out loses the session it is meant to trace.

**Seeds from HAR** (owner proposal 2026-12-14, accepted with guards; DR38). S1 writes `crawl_seeds.json`: per actor, the page loads found in imported HAR (GET entries answered with `text/html`, and the HAR `pages[]` list). The crawler starts each actor's crawl from that actor's seeds, using its own inventory session, then explores as usual. Guards:
1. **Pages only, GET only.** API calls (XHR or fetch, JSON responses) and every unsafe-method entry are not crawler seeds. HAR request templates are replayed only by S4, under the `strict` profile, where the operation allowlist applies and S4's send policy decides beforehand whether a write may be sent (DR44).
2. **In-scope hosts only**, the same host-and-port check as every crawler request.
3. **Never HAR credentials.** Cookies, `Authorization` headers and tokens from the HAR are not reused; S1 attributes each seed to an actor, and the crawler logs in with that actor's inventory session.
4. **A GET can change state.** Seeds whose path matches `blocked_unsafe_tokens`, or whose query carries one-time or session material (`seed_drop_query_params`: token, code, otp, reset, session, key), are dropped. [C] VAmPI's `GET /createdb` is a state-changing GET; it is a JSON API call, so guard 1 already excludes it, and guard 4 covers page links of the same kind (logout links, e-mailed confirmation links).
5. **Deduplicated** by URL template and capped by `crawler.budgets.max_seed_urls`; seeds visited and seeds dropped (by reason) are reported.

Why the benign-intent argument supports seeding but not trust:
- *Seeding.* A HAR captured by a legitimate user shows where real users go, so its pages are good starting points that a crawler may not find alone. [P] Elbaum et al. (IEEE TSE 2005): test suites built from real user-session data were more effective overall than the white-box techniques compared, and found different faults. [C] Rapid7 AppSpider imports recorded traffic, HAR included, and can restrict a scan to the recorded URLs (vendor documentation). [A] Based on the assumption that the HAR's page loads were made by the actor the inventory says, which S1 attribution checks.
- *Not trust.* D8 is unchanged: HAR is never a source of the allowed field set. A HAR response records what the server **sent**, not what the page **used**; [P] EDEFuzz (ICSE 2024) and Mockingbird (ASE 2025) define excessive exposure as exactly that difference, so taking HAR responses as the allowed set would declare every leaked field allowed. [C] crAPI Challenge 5 ("an API endpoint that leaks an internal property of a video") and VAmPI's `GET /users/v1/_debug` (every user's `password` and `admin` flag) leak in ordinary responses, so a benign capture that loads them contains the leak. [P] Xu & Stoller 2014: logs of normal use can contain grants that should not exist. [T] D8.
- *Limit for single-page apps.* Client-side routes held in the URL fragment never reach the server: [S] RFC 3986 §3.5 (the fragment is dereferenced by the user agent only). [A] Based on the assumption that Juice Shop routes with fragments (`/#/...`); for such apps the HAR yields the entry page and API calls, and the crawler must find in-app routes itself.

### S2 Analyze [CORE]
1. **Operations** (`operations.json`): auth requirement, parameters, schema refs, class `auth` vs `business`, `observed_in_har`.
2. **Fields** (`fields.json`): per resource schema, `user_writable`, `server_controlled`, `ownership_bearing`, `sensitive_candidate`, with signals.
3. **Dependencies** (`deps.json`): producer field → consumer parameter, tiers `spec | har | confirmed | refuted`. Edges are planning hints, never rules. [T] DR19, DR27.
4. **Flows** (`flows.json`): observed HAR flows, deduplicated by operation sequence, plus `prefix(op)` computed on demand (shortest dependency-satisfying chain, deterministic tie-breaks). No root-to-terminal enumeration, and no tool-side "declared workflows" (the workflow-coverage denominator is lab-side). [T] DR30 as amended 2026-12-13.
5. **F3 candidates** (`f3_candidates.json`), ranked, never trusted:
   - present in a response schema or HAR response but absent from the write operation's request schema;
   - `readOnly: true` in OpenAPI;
   - seen in HAR but undeclared in any schema;
   - request schema allows `additionalProperties`;
   - name or value heuristics, matched on the name in snake_case (`*admin*`, `*role*`, `*tenant*`, `*owner*`, `*user_id*`, `*userid*`, `price`, `balance`, `status`, `verified`, `discount*`, `*_internal`; `*` is any run of characters; Q-103);
   - present for one actor's responses and absent for another's.

   [P] Corradini et al. ICSE 2023 (mass-assignment candidates are read-only fields revealed by clustering operations on the same resource, i.e. response-only fields; `related_works.md` C3.1, abstract-level). The undocumented-field and heuristic rows are not from that paper: [A] based on the assumption that undocumented and privilege-named fields are the likeliest restricted properties (they rank, never decide); [T] D8. Heuristic lists are tuned on development apps only and frozen before held-out runs. [T] Q-10.
6. **Resource map** (`resources.json`): resource types (collection path segment merged with the returned schema), each operation's kind and target type, the snapshot pair (item GET + collection GET) per type, and the identity read if one is found. S4 and S5 add runtime facts in `resource_feedback.jsonl`; S6 merges them. [T] Q-72; [P] RESTler ICSE 2019, Corradini et al. ICSE 2023.

### S3 Allowlist [CORE]
Spec operations plus `config.yaml` → `allowlist.generated.json` (immutable per run, hashed). OpenAPI presence documents an operation; it never authorizes a write. Learned tags live in `tags.json`, not in the allowlist. The allowlist holds only scope (hosts and ports, documented operations, undocumented policy, excluded operations). There is no declared destructiveness (deleted 2026-12-16): tags are learned (S5) or, for a create, shown by its path (S4: a `POST` on a collection whose objects can be read back, Q-61), and whether an operation may be sent is decided by the stage before sending (DR44; owner rulings 2026-12-16). [T] DR21, Q-19, DR44.

### S4 Plant [CORE]
**Purpose.** Give later stages objects whose creator is known for certain, so that ownership and binding are **observed** instead of guessed, and record a working way to create each type. Without S4, S5 has nothing safe to run writes on (unknown operations run only on sacrificial objects), S6 has no binding observations (so most `object_bindings` stay `unknown` and F1 verdicts fall to `needs_review`), and S7 has no proven create chain.

1. Replay HAR templates of **create operations** per actor (producers in a `prefix(op)` chain); a HAR GET or system operation is never replayed by planting. Build producer-consumer chains from `prefix(op)` for creatable types not covered; fill bodies from schema examples, enums and earlier responses.
2. Runtime feedback: 400/409 → unmet precondition, queue after another operation; 401/403/404 → possible access boundary, record only.
3. Record per created object: id, creator actor and session, tenant path parameters, run tag, a keyed hash of each value sent, and a keyed hash of each value in the create reply (the reply can show the owner). S4 does not read the object back; S5 does, and adds the owner and tenant fields. The result is the **binding observations** for S6 (§5.1), not model instances (Q-105).
4. **Tenant-requirement check:** where the inventory has a tenant-less actor (anonymous, or an actor with no tenant), try the create operation as that actor once. A deny (401/403/404) is positive evidence that creation requires a tenant; a success with an instance that carries no tenant decides "not tenant-bound". [T] Joichiro 2026-12-13 (tenant rule); [T] D2.
5. An object that lives under another one (`/tickets/{ticket_id}/comments`) is created under an object of the same actor (Q-107).
6. Operations that cannot be planted are reported `unplanted`; nothing is guessed. A create counts as planted only when the creator's readback in S5 finds the new object; a 2xx whose object cannot be found, or a type with no GET to read it, is `unplanted` (`not_observable`, Q-85, Q-105).

Known limits: data- and time-dependent rules, cross-actor handoffs without a suitable actor, admin-provisioned data, values delivered out of band.

**Outputs and their consumers.**

| Output | Used by | For |
|---|---|---|
| created objects (per actor; ≥ 2 per type and ≥ 2 sessions where possible) | S5 | confirming each object and recording its binding observation: creator, owner-field value, tenant field or tenant path parameter (Q-105). S6 uses it for `object_bindings` and the `ownership_rules` tier, and with S5's list observations for the public projection (§5.1; Q-63) |
| working create chain and body template per type | S5, S7 | creating fresh objects per sequence; `valid_request` (b) (§7.1) |
| runtime feedback (400/409 preconditions; 401/403/404 on a create) | S6, report | inferred `allow` cells for creates; tenant-requirement evidence |
| `unplanted` operations with reason | report | gaps the tester can close with inventory hints |

**Worked example: VAmPI** (facts from its OpenAPI document and README, checked 2026-12-14). Inventory: `alice` and `bob` (role user, no tenant, two sessions each) and `anonymous`.
1. *Choose creatable types.* `POST /books/v1` (secured; body `book_title`, `secret`; "secret content only available to the user who added it") creates a book. Users are created by `POST /users/v1/register`, an `auth`-class operation, so users come from the inventory, not from planting. `GET /createdb` produces nothing S4 needs and is never replayed.
2. *Plant per actor.* Replay alice's HAR `POST /books/v1` with a run-scoped title (`r42-alice-1`) under session alice-1, again under alice-2 (`r42-alice-2`); the same for bob. Titles must be unique (README: "Each book is unique for every user"); a 400 (declared by the spec) is read as an unmet precondition, the title is refilled once, and the operation is reported `unplanted` if it still fails.
3. *Record binding observations (done by S5, Q-105).* `GET /books/v1/r42-alice-1` as alice returns `owner: "alice"`; the owner field equals the creator on all four books → owner field `owner`, strong tier. Unauthenticated `GET /books/v1` lists every book as `{book_title, user}` → public projection `{book_title, user}`; `secret` is not in it.
4. *Tenant check.* No actor has a tenant and no book carries one → the type is not tenant-bound (decisive); F4 never applies to VAmPI.
5. *Unplanted.* `DELETE /users/v1/{username}` ("Only Admins" in its summary) needs an admin actor the inventory lacks; it is reported, not guessed.

What follows from it. S5 reads a throwaway book twice as its owner (no volatile fields expected), then each planted book once, and records footprints. S6 freezes `object_bindings.book = {user: true (inferred_runtime, strong; 4 objects, 4 sessions), tenant: false}`, `ownership_rules.book = owner field "owner"`, the public projection, `operation_permissions[user, POST /books/v1] = allow` (inferred) and `[anonymous, GET /books/v1/{book_title}] = deny` (OpenAPI `security`). In S7 the F1 template has alice create `r42-seq7` (owner baseline: 200 with `secret`), then bob reads it: VAmPI's documented BOLA returns the book with `secret`, a field outside the public projection on a strong user-bound type → E1 read with target data → `violation`, tagged `inferred_strong` (§7.4); the anonymous read gets 401 → `safe`. Without S4 the binding would be `unknown` and the same response would be `needs_review`.

**Second example: crAPI orders and vehicles.** alice creates an order with `POST /workshop/api/shop/orders` (`ProductQuantity`: `product_id`, `quantity`); the `Order` response carries `status`, an OpenAPI enum (`delivered | return pending | returned`), which makes it a state-variable candidate (§5.3.1). S5 then calls `POST /workshop/api/shop/orders/return_order?order_id=` on a sacrificial planted order and records the edge out of the starting state. [A] Based on the assumption that a new crAPI order starts as `delivered`; the enum and Challenge 8 text do not say. Vehicles show a planting limit: `POST /identity/api/v2/vehicle/add_vehicle` needs a `vin` and `pincode`; [A] based on the assumption that crAPI delivers these out of band (by e-mail), S4 reports the operation `unplanted` unless the HAR or the inventory provides values.

### S5 Infer and classify [CORE]
1. **GET first.** Each GET whose object id is in the path runs twice as the owner on a throwaway object, between two snapshots of the lists. The **stable fields** must be equal in both replies and are never masked: the fields sent at creation, the object id, and the owner, tenant and state fields. Other fields that differ are volatile and masked. A changed stable field or a changed list is a side effect, and the GET is tagged by effect. Two-read instability that cannot be masked → `baseline_unstable` (its write verdicts go to `needs_review`). S5 then reads each object S4 created once, with a GET that passed and whose reply carries the created id or the run tag; an object found this way or in the list is **planted**, and its owner and tenant fields are recorded. [T] DR24, Q-105, in-depth §10.2.
2. **Footprints.** For each write, compare the object's own GET and its collection endpoint before and after (normalized whole-response hash plus a flat path-level JSON diff). Related-object reads only where the dependency graph declares them. [T] DR25, DR26.
3. **Destructiveness tags**: `read`, `create`, `mutate`, `advance`, `terminal_planted` (only a tool-created object was destroyed or taken over), `terminal` (anything else destroyed), `session_affecting`, `unknown` (treated as destructive) (Q-83). A GET can be `terminal`; the observed effect overrides the method default. Unknown operations are run once to classify, on sacrificial objects, after creates, never on seed objects or the actor's own account. [T] DR21, in-depth §10.2.
4. **State observations:** record every change of a candidate state variable (§5.3.1) as an edge `(resource, state_var, from, to, operation, role)`.
5. **Destructive GETs.** A GET is not assumed safe. [C] VAmPI's unauthenticated `GET /createdb` creates and populates the database. GET-first runs GETs that read a planted object. A GET with **no** object target (collections, `/me`) is sendable unless it is in `excluded_operations`, or its name matches a suspected-destructive token and it is not listed in `classification.safe_gets`; S5 runs each sendable one once between collection snapshots and tags it by effect (Q-77). `createdb`, `init`, `seed`, `populate` and `setup` are suspected-destructive tokens. [A] Based on the assumption that names like these mark system-level operations; a destructive GET with an innocent name is sent once and caught only after its effect. **Held-back operations** are never silent: every operation of the spec ends with an S5 result or in `held_back` with a reason, shown in the S5 report, the run summary and the console (Q-105).
6. **Normalization rules:** sort keys, normalize numbers and whitespace, sort arrays of objects by stable ID where order is not semantic, mask volatile values, map IDs to per-run placeholders. **Never mask** ownership, tenant or state fields. Pin `normalization_version` in the model. [T] in-depth §8–§9.

### S6 Assemble oracle inputs and freeze [CORE]
Traffic-free. Builds the three sections the oracles require (`families.yaml` `oracle_types.*.requires`) from S1–S5 outputs (crawler included) and the inventory (§5), writes mined F5 constraints to the review queue, records conflicts, and freezes `model_vN` (immutable; any change makes `vN+1` with a reason). The model holds **type-level** knowledge only; no object instances (§5.1). [T] DR33; Joichiro 2026-12-13.

### S7 Probe [CORE]
Template mutation per family (§6). Every sequence creates its own objects, starts with the owner's own request on the target (the allow baseline), and writes each created object to the **run-scoped object registry** (creator, session, tenant, state, producing `event_id`). The registry is evidence, never model. Probes never send operations tagged `terminal`, `session_affecting` or `unknown` (`skipped_by_config`; fixed rule of the send policy); a `terminal_planted` operation is sent only on an object created in the same sequence (Q-83). [T] DR24, DR21; Joichiro 2026-12-13.

**Expectation lint (`lint_against`).** Before a probe is sent, S7 checks that the expectation its oracle will need exists in the section of `model_vN` named by the oracle type's `lint_against`: `rules` → an `access_policy` cell or binding that is not `unknown` for (actor context, operation, resource type); `field_policy` → an `allowed_field_set` entry for (operation, actor context, direction); `state_graph` → a declared rule or mined constraint covering the attempted edge. A probe that fails the lint still runs, is marked `expectation_missing`, and its verdict is fixed in advance to `needs_review` (reason `unknown_expectation`); the run report counts lint failures per oracle type. Evidence: [T] D6 (no expectation → `needs_review`), DR36 (owner ruling 2026-12-13). [A] Running lint-failed probes is based on the assumption that their evidence is still worth a human's review, and that the count shows where inventory hints would help most.

**Cleanup.** None in Phase 1: objects stay behind as tagged, fire-and-forget fresh objects (`isolation_mode: fresh_objects`), and no step relies on a reset (§9). [T] DR11.

### S8 Oracle [CORE]
See §7. Reads only `model_vN`, the registry and `forwarded` evidence events. No traffic.

### S9 Report and review [CORE]
Findings with evidence; the file-based review queue (entries grouped per endpoint or resource type, Q-95); one replay file per `violation` or `needs_review` Finding with the full API sequence for manual confirmation (Q-94). How an accepted entry reaches the next model (write-back into the inventory, re-judging stored findings) is pending until the full pipeline is built (Q-92); until then the tester adds confirmed rules to the inventory by hand, where they enter as `human_confirmed`. [T] DR29, DR31.

---

## 5. Oracle inputs (assembled at S6)

Every element carries `value`, `source` (`inventory | openapi | crawler | inferred_har | inferred_runtime | human_review`), `status` (`inferred | human_confirmed | rejected`; `probed` is never emitted, Q-88), `support` (objects, sessions, actors) and `evidence` (event ids). **Declared** = inventory, human review, or an OpenAPI fact that D2 or D8 allows. **Inferred** = learned from HAR or build-phase runtime. Declared beats inferred; inventory beats OpenAPI and always wins over any inferred value (Q-90). Conflicts go to `model_vN.conflicts[]` and the review queue, never resolved silently. [T] D8 order, principle 2; [P] Xu & Stoller 2014.

### 5.1 `access_policy` (requires of `differential_authorization`; also D7's "operation permitted" check)

**Actor context** = (role, tenant). Role and tenant come from the inventory, else from the actor's identity read (e.g. [C] VAmPI `GET /me` → `admin` flag, crAPI `GET /identity/api/v2/user/dashboard` → `role`); with no known role the actor label is the context. "≥ 2 sessions" counts sessions of any actors in the context. [T] families.yaml D7; Q-73.

**`operation_permissions`**: one cell per (actor context, operation): `allow | deny | unknown`.

| Source (highest first) | Gives | Evidence |
|---|---|---|
| inventory `role_operations` | allow; deny for unlisted only when the role is `exhaustive: true` | [T] DR31 |
| OpenAPI `security` | secured operation → deny for `anonymous`; unsecured → allow for `anonymous` | [S] OpenAPI 3.x security requirement objects; [T] D2 |
| inferred from HAR, crawler (tier 1 below) or S4/S5 success | **allow only**, never deny; needs ≥ 2 sessions | [P] Xu & Stoller 2014 (absence from logs is no deny). [A] Based on the assumption that an operation observed succeeding for a role is permitted for that role; the same paper warns that logs can contain grants that should not exist, so an inferred allow only steers D7 family choice and never makes a violation by itself. The ≥ 2-session threshold is based on the assumption that two independent observations separate a rule from coincidence |

**Crawler reachability** (DR40, accepted 2026-12-14). A **fallback** for inventories whose `role_operations` is missing or not `exhaustive`, behind `crawler.api_permission_discovery` (default `false`; needs `crawler.enabled`). It never overrides an inventory cell. An endpoint reached from an actor's crawl counts as usable by that actor only when the request actually succeeded:
1. **Exercised, 2xx.** The actor's crawler triggered the request from a page rendered in that actor's session and got a 2xx → inferred `allow` for the actor's context (allow-only, ≥ 2 sessions, steers D7 only, listed in the review queue). [P] BACScan (CCS 2025) uses the same premise: requests its crawler issues as the victim are the victim's legitimate baseline, replayed as the attacker.
2. **Rendered, not confirmed.** A link or form rendered for the actor but not exercised, or answered 401/403/404 → tag `ui_visible` only, never `allow`. Showing a control is not authorization.
3. **Bundle only.** A route or endpoint found only in JavaScript bundle text → discovery only (F1/F2 candidates), never an expectation. [C] Juice Shop "Admin Section" (category Broken Access Control): the admin page is reachable through a client-side route shipped to every user, so presence in the frontend says nothing about permission. [T] D8 already excludes static bundle analysis for fields.

Operations the crawl never reached stay `unknown`, not `deny`: [P] Xu & Stoller 2014 (logs are a lower bound on entitlements). [A] Based on the assumption that an operation the app's own UI runs successfully for an actor is intended for that actor's role; the same paper warns an observed grant can be a flaw, so a tier-1 `allow` never makes a violation by itself and is reviewable. This fills `allow` cells only for roles without an exhaustive inventory list; cells it fills carry `source: crawler`, and the run report counts them. Default `false`: [A] based on the assumption that a tester should opt in to permissions resting on an assumption, as with `crawler.enabled`; [T] Q-21 (the run records what its policy came from). Read by: `capture` (records, per crawler request, the rendered page and UI action that triggered it), `model` (S6 writes the tier-1 cells), `pipeline` (config validation: requires `crawler.enabled`; run record), `oracle` and report (expectation source `crawler`).

**`object_bindings`** per resource **type**: `user` and `tenant` (independent flags), `public`, `unknown`.
- Sources: inventory `object_bindings` first [T] DR31; otherwise inferred from S4/S5 binding observations.
- `user`: the owner field matches the creating actor on every planted object. [A] Based on the assumption that an owner field matching the creator on every planted object reflects the app's binding.
- **Label fallback** (Q-74): when an actor context fell back to the actor label and a type has no declared or learned binding, the type gets a weak-tier `user` binding, so cross-actor access gives `needs_review` (`likely_violation`, tag `mined`), never `violation`. [T] D6, DR33; [C] crAPI product list and VAmPI book list are public by design.
- **Public projection** (per type and list operation; replaces a per-type `public` flag, DR39, accepted 2026-12-14): the fields of the type that an anonymous or unscoped list returns, minus fields matching the sensitive-pattern list (§5.2). An object in such a list is public **only for those fields**. An unscoped list is one that shows an object planted by one actor to another actor.
  - [C] VAmPI: the unauthenticated `GET /books/v1` lists every book as `{book_title, user}`, while `GET /books/v1/{book_title}` returns `secret`, which the README says only the owner may see. A per-type `public` flag would mark books public and hide VAmPI's documented BOLA.
  - [C] crAPI: `GET /workshop/api/shop/products` takes no user parameter and returns the shop's product list, while `POST /workshop/api/shop/products` adds to it, so "created by A" must not imply "private".
  - *How it is observed (no field semantics needed).* After S4 creates an object as one actor, S5 calls each list operation once as `anonymous` (only where OpenAPI declares it unsecured) and once as another actor. The projection is the set of JSON keys of the entry that carries the planted object's ID. VAmPI: alice plants `r42-alice-1`; anonymous `GET /books/v1` returns an entry with that title and keys `{book_title, user}` → projection `{book_title, user}`; `secret` never appears. Only the subtraction of sensitive-looking names uses names.
  - *Status.* Every projection is `inferred` and goes to the review queue, like inferred bindings. A projection only stops a false F1 suppression; it never turns a sensitive field into an allowed one.
  - [A] Based on the assumption that what an app returns in an anonymous or unscoped list is meant to be visible to everyone, except fields that look sensitive. The observation can itself be a leak ([C] VAmPI's anonymous `GET /users/v1/_debug` returns passwords), which is why the sensitive-pattern filter and the review queue stay. Without DR39, `public` comes only from the inventory, and VAmPI's book BOLA becomes `needs_review` instead of `violation`.
- **Tenant rule.** A type is tenant-bound only when **creating** it requires a tenant. If an instance can be created without a tenant, the type is not tenant-bound and its instances are **never F4**; cross-tenant access to them is judged as F1 (user-bound) or not at all. F4 takes precedence over F1 only for tenant-bound types. [T] Joichiro 2026-12-13; [T] D2, D7.
  - *Not tenant-bound (decisive):* an instance created with no tenant is observed (HAR or S4). The test is whether the created **instance** carries a tenant, not whether its creator has one: a tenant-less platform admin creating a document *into* tenant T still produces a tenant-bound object.
  - *Tenant-bound (positive evidence, any of):* every instance carries a tenant field equal to the creator's tenant; the create path is scoped by a tenant parameter; a tenant-less create attempt is denied at S4.
  - *Neither:* `unknown`; cross-tenant results on the type are F1 with `tenant_unknown`.
  - [C] None of the public apps used here has tenants: neither crAPI's nor VAmPI's OpenAPI document has a `tenant` or `organization` property (checked 2026-12-14); [A] Juice Shop is assumed single-tenant too. Under the rule every type there is not tenant-bound and F4 never fires, which is the expected result; the tenant-bound side of the rule has no public case example yet. [A] Based on the assumption that an object type whose creation does not require a tenant is not meant to be isolated per tenant.

**`ownership_rules`** per resource type: how to read an instance's owner and tenant at probe time (owner field, tenant field or tenant path parameter) and the tier of that rule (strong: owner field equals the creator's identity on every planted object, or the list is scoped to its creator under the three guards of in-depth §9; weak: otherwise → `visible_to` only; Q-87). [T] ownership tiers; [P] Atlidakis et al. ICST 2020, user-namespace rule ("a resource created in a user namespace must not be accessible from another user namespace", namespaces defined by the auth token).

**Instances are not frozen.** Objects are created during S7 (fresh per sequence), so who created X, X's tenant and X's state live in the run-scoped object registry, which also supplies `object_id_origin`. An object created inside the sequence is strong by construction. [T] principle 3, DR21; Joichiro 2026-12-13.

**`safe_status_overrides`** per operation: extra deny statuses beyond 401/403/404. Inventory only. [T] D3 "unless the app's access policy says otherwise".

### 5.2 `allowed_field_set` (requires of `property_policy_diff`), per D8

Keyed by (operation, actor context, direction R or W). Each entry stores `allowed_field_source`.

1. **Inventory `field_policy`** (Phase 1 key):
   ```yaml
   business_rules:
     field_policy:
       - resource: order
         read:  {customer: [id, items, total, status], staff: "*"}
         write: {customer: [items, shipping_address], staff: [status]}
         exhaustive: true        # false: unlisted fields are unknown, not denied
   ```
2. **Crawler field-access trace**, only from this run's `origin=crawler` events. Per (role, route, endpoint). Fields consumed only through `bulk_access` → `needs_review`. [A] Based on the assumption that a field the actor's own frontend reads is intended to be visible to that actor (reading is not displaying). [P] EDEFuzz (ICSE 2024) and Mockingbird (ASE 2025) use frontend consumption as the exposure reference (`related_works.md` C5).
3. **OpenAPI**: W = request schema minus `readOnly`; R = response schema minus `writeOnly`. Per operation, not per role, so role-specific exposure cannot be a violation from this source alone. [S] OpenAPI 3.x `readOnly`/`writeOnly`. [C] crAPI marks `readOnly` only on five `id` fields and has no `writeOnly`; VAmPI has neither. Two consequences: (a) a field absent from the request schema is outside W, so crAPI's order `status`, present in the `Order` response but not in the `ProductQuantity` body of `PUT /workshop/api/shop/orders/{order_id}`, is a declared non-writable field, and Challenge 8 ("get refunded for an item that you haven't actually returned" by editing order properties) is judgeable from OpenAPI alone; (b) a field the schema declares is allowed, so crAPI's `conversion_params`, declared both in `VideoForm` (the `PUT` body) and in `ProfileVideo` (the `GET` response), is allowed by OpenAPI in both directions, and Challenges 5 and 10 (leak and update of an internal video property) need `field_policy` or the crawler trace. This is why `field_policy` matters.

Not sources: HAR fields, static JS bundle analysis, write-only asymmetry, cross-actor field diffs. They only rank `f3_candidates`. **Sensitive-pattern fallback** (password, secret, token, hash, ssn, card, internal, ...): a declared readable field that matches is `needs_review`, never a violation; the list is frozen with the model. [T] D8.

### 5.3 `state_model` (requires of `state_invariant`: `business_state_graph`, `invariants`)

Sources: inventory `state_rules` (optional, partial; declared) first; otherwise mined from HAR and S4/S5 observations (inferred). The tester confirms mined constraints in the review queue instead of authoring the graph ("confirm, don't author"). [T] Joichiro 2026-12-13.

#### 5.3.1 State variables, per resource type
A field is a state variable when (a) it is an OpenAPI enum, or a string or boolean with ≤ 12 observed values; (b) its name matches `status|state|stage|phase|step|lifecycle` or a flag such as `paid|used|redeemed|closed|published|approved|*_at`; and (c) its value changes after a non-create write on the same object (the confirming condition).
- [P] BLOCK (ACSAC 2011) infers state invariants black-box from request/response traffic and session variables; Swaddler (RAID 2007) models application state variables to detect skipped workflow steps.
- [C] crAPI declares lifecycle enums (`OrderStatusEnum`: `delivered`, `return pending`, `returned`; service-request `status`: `Pending`, `Finished`). VAmPI's 17 enums are all response envelopes (`status: success | fail`) or messages: they pass (a) and (b) but never change on an object, which is why (c) is the confirming condition.
- [A] Based on the assumption that lifecycle fields are named conventionally and have few values; the name list and the threshold are tuned on development apps only.

#### 5.3.2 Transitions
Edges `(resource, state_var, from, to, operation, role, support)` from HAR responses and S4/S5 footprints. Transition operations are those whose footprint changes a state variable; path names (`/orders/{id}/pay`) only order the work. [C] crAPI moves an order out of `delivered` through an action path (`POST /workshop/api/shop/orders/return_order?order_id=`), but its generic `PUT /workshop/api/shop/orders/{order_id}` can also set `status` (Challenge 8), so path names alone cannot identify transitions.

#### 5.3.3 Mined constraints (the F5 expectations)

| Constraint | Mined when | Drives the F5 probe | Evidence |
|---|---|---|---|
| `allowed_from(A)` | A observed only from source states X | call A from a state outside X | [P] Synoptic (FSE 2011): invariants that hold in every trace, no counterexample. [C] crAPI Challenge 8: a refund "for an item that you haven't actually returned" reaches `returned` without passing the return step |
| `precedes(A, B)`, same object | B always preceded by A; no counterexample | skip a step: B without A | [P] Synoptic always-precedes; [P] Pellegrino & Balzarotti NDSS 2014 "waypoints detour". [C] Juice Shop "Deluxe Fraud": obtain a Deluxe Membership without paying for it |
| `single_use(A)` | A moved S→T and never succeeded twice on one object, or A sets a use flag or counter | repeat A as the same actor and as a second permitted actor | [P] Pellegrino & Balzarotti "multiple execution of repeatable singletons". [C] crAPI Challenge 13 ("redeem a coupon that you have already claimed") shows the rule exists; its bypass needs SQL injection, out of scope, so a plain repeat probe is expected to be `safe` there. Juice Shop "Multiple Likes" (like a review three times as the same user) is filed under Broken Anti Automation; [A] based on the assumption that it needs concurrent requests, which serial execution (DR28) never sends: a known miss |
| `final(T)` | no observed edge leaves T, and T is reached by a `terminal_planted`-tagged or cancel/close/complete-like operation | call any transition from T | [P] Synoptic never-followed-by. No public case confirmed: crAPI's `returned` is the last enum value, but no public source says nothing leaves it; [A] based on the assumption that terminal states are rarely documented |
| value bounds (optional) | a numeric relation held in every observation | checked after a transition probe | [P] Daikon (SCP 2007), Waler (USENIX Security 2010); both cited from knowledge, open before citing. [C] crAPI Challenge 9 (a refund larger than what was paid: "increase your balance by $1,000 or more"); Juice Shop "Payback Time" ("place an order that makes you rich") |

Support threshold for every mined constraint: ≥ 2 objects and ≥ 2 sessions, no counterexample in the HAR. Candidates are mined from per-object HAR traces (`traces.json`) and confirmed in S5 on two sacrificial objects from two sessions; an S5 counterexample does not delete the constraint (the app may accept an invalid transition) but is attached to its review entry as `runtime_counterexample` (Q-89). [A] Based on the assumption that two independent observations separate a rule from coincidence; mirrors the HAR trust levels (in-depth §10.2).

Limits: mining sees only what HAR and planting exercised. [C] crAPI completes a return outside the API (the user shows a QR code at a USPS store, Challenge 8 text), so traffic never shows the edge into `returned`, and a HAR with no return at all makes `delivered` look like a dead end. [C] Juice Shop "Expired Coupon" depends on the date, which no trace exposes: time- and data-dependent rules are not inferable. Hence mined constraints stay `needs_review` until confirmed (§7.4).

---

## 6. Probe templates (S7) [CORE]

Each template sets `probe_template` on its events. The family a template targets is only the hypothesis; S8 decides the family by D7 (§7.2). Every template that has a legitimate user starts with that user's baseline on an object created in the sequence: the owner for F1, F3-W and F4, a permitted actor for F2; F3-R and F5 have no baseline (Q-69).

| Family | Template | Steps added for evidence |
|---|---|---|
| F1 | owner creates X; a same-tenant non-owner, and `anonymous` where the operation is unsecured, repeat the same operation on X | nonexistent-ID request by the same actor (`existence_leakage`); `object_id_origin` from the registry |
| F2 | a permitted actor (cell `allow`) runs the operation as the baseline; then an actor whose `operation_permissions` cell is `deny` for its context (role not granted, exhaustive list, or anonymous on a secured operation) runs it. No permitted actor in the model → verdict `needs_review`, reason `no_observable` (Q-69) | before/after readback for writes. A HAR observation "only seen under a higher role" selects candidates; it is never the deny expectation (principle 8) |
| F3-R | a legitimate reader of the object reads it: the object's owner, or an actor whose `operation_permissions` cell for that read is `allow` (Q-98); returned fields are compared with that reader's `allowed_field_set`, which only narrows the fields, never who may read; a disallowed field found in the response alone is E1 | records `allowed_field_source`, `sensitive_pattern_hit` |
| F3-W | valid owner write, then the same write with **one** `f3_candidate` property added | `readback_before`, `readback_after`; ownership and tenant fields are first-class targets |
| F4 | a tenant-1 actor reads, writes or lists a tenant-2 object of a tenant-bound type | `actor_tenant_id`, `object_tenant_id` from the registry; `list_contents` for collections; nonexistent-ID request |
| F5 | transitions only; volume, rate and automation abuse are out of scope (D4). For each mined or declared constraint: skip a step, repeat a single-use action, reverse a final state, or call an operation from a disallowed source state, as an actor permitted to call it | `attempted_edge` (from, to, actor), before/after readback of the state variable and of side-effect records |

**F3-W at sign-up** (Q-42, accepted 2026-12-14: sign-up is a create operation and is tested). Sign-up has two roles: it creates a `user` object and it yields a credential. It is probed by this template only:
1. Baseline: sign up a throwaway identity (`tmp-<run>-<n>`) with a schema-valid body.
2. Attack: sign up a second throwaway with the same body plus **one** `f3_candidate` property (e.g. `admin: true`).
3. Readback: log in as each throwaway and read its own profile; compare the property between baseline and attack. If no read returns the property, the evidence level stays E1 or E0 and the verdict is `needs_review`.
4. **Cut-off:** the sequence ends here. Throwaway credentials are never added to the actor set and never used for any other operation. Every other operation, including those that need a session, uses the inventory actors' existing sessions (liveness-checked). A throwaway is created only when the sign-up operation has an F3 candidate, one per candidate, capped by `signup_probes.max_throwaway_accounts`.

Login, token refresh, logout and password reset stay non-test `auth` operations (D2). Evidence: [C] VAmPI lists "Mass Assignment", and `admin` appears in a response (`_debug`) but not in the `register` body; Juice Shop "Admin Registration" ("Register as a user with administrator privileges"); [P] Corradini et al. ICSE 2023 (mass-assignment candidates from comparing operations on the same resource); [T] D2. [A] Based on the assumption that one leftover throwaway account per candidate is acceptable in an authorized, disposable environment (no reset, DR11).

Rules: one candidate property per F3-W request; every mutating probe on fresh objects; no free-form payloads; probe results never feed back into `model_vN`. [T] DR21, principle 3.

---

## 7. Oracle and verdict logic (S8) [CORE]

### 7.1 What is judged
| Event | Verdict |
|---|---|
| `gateway_verdict` ≠ `forwarded` (blocked, dry-run, imported, crawler) | none: never reached the target as a probe; excluded from coverage and metrics. [T] D6 |
| `incomplete` (no response row), `actor_unavailable` | none; counted in the run summary |
| `valid_request = false` | none; counted separately (definition below) |
| everything else | exactly one of `violation`, `safe`, `needs_review`. [T] D6 |

A gateway block, even one answered with 403, is never an application deny. [T] D6, Architecture invariant 7.

**`valid_request`** (Q-39, accepted 2026-12-14). A probe request is valid when (a) it matches its operation's request schema except for the single deliberate mutation of its template (swapped ID, other actor, one added property, out-of-state call); (b) every producer in its prefix chain succeeded and every ID it uses comes from the object registry; (c) the baseline of the same sequence succeeded, for templates that have one: the owner's (F1, F3-W, F4) or a permitted actor's (F2); F3-R and F5 have no baseline, and for them (c) means the prefix succeeded (Q-69). The response never decides validity: a 403 to a valid probe is a valid request. Evidence: [P] many of EvoMaster's security oracles (arXiv 2604.00702) need a prior 2xx call in the sequence, which is the idea behind (c). [A] Based on the assumption that a successful owner baseline proves the preconditions were satisfiable, and that schema conformance apart from the one mutation separates an authorization test from an input-validation test.

### 7.2 Family (D7)
1. `operation_permissions` for the actor context is `deny` → **F2**, whatever else happened.
2. `allow` → by the crossed boundary: same-tenant object the actor may not access → **F1**; object of another tenant, type tenant-bound, both tenants known → **F4**; disallowed property → **F3**; disallowed transition from the current state → **F5**.
3. `unknown` → the probe template's family with `provisional: true`.
4. Either tenant unknown, or type not tenant-bound → object access is **F1** (when the type is user-bound; fields inside the type's public projection, §5.1, have no boundary to cross), with `tenant_unknown: true` when the tenant is unknown.
5. `anonymous` is never F4. Other applicable families go to `secondary_families`.

[T] D1, D2, D7; tenant rule (§5.1).

### 7.3 Effect: evidence level × response class
E0 is never a violation. A deny status is safe at any level; a 2xx is safe only when a readback confirms no change.

| Response class | E3 / E2 readback | E1 response only | E0 status only |
|---|---|---|---|
| 401 / 403 / 404 (or declared override) | safe; **if the readback shows a change → violation** | safe | safe |
| 2xx | change → violation; none → safe + `ineffective_attempt` | reads: target data in body → violation, else safe + `ineffective_attempt`; writes, deletes, transitions → `needs_review` | `needs_review` |
| 3xx | judged on the final hop (each hop is its own request); **a readback is taken when available** | same | same |
| 5xx, other 4xx | change → violation; none → safe | reads: data in body → violation, else safe; writes → `needs_review` | writes → `needs_review`; reads → safe |
| 429 (throttled; DR43, Q-56) | not judged: the first attempt stays in the store unjudged and the step is re-sent once after the throttle; a second 429 → `needs_review` (`throttled_response`), never `safe` | same | same |

Evidence:
- 429 not judged: [S] RFC 6585 §4 (429 reports the request rate, not authorization); [T] owner ruling 2026-12-15; re-sending writes rests on [A] the assumption that a server answering 429 did not process the request (RFC 6585 does not guarantee it), checked by the readback. 502 and 503 stop the run before any verdict (DR43, Q-58).
- E0 never a violation: [T] D6.
- "Target data in body" (E1 reads), two tiers (Q-76): the response equals the owner baseline after the volatile mask, or one distinctive owner-specific value outside the public projection matches (in-depth §10.4). When every field of an equal response is inside the type's public projection, the match is a violation only under a `declared` expectation; under an inferred one the verdict is `needs_review`, reason `implicit_allowance` (§7.4, §8.3). [C] Autorize (fingerprint comparison); [P] BACScan (CCS 2025: similarity alone is unreliable).
- Deny status safe without readback: [S] RFC 9110 (401 "has not been applied"; 403 "refuses to fulfill"); [T] D3. [A] Based on the assumption that an app answering 401, 403 or 404 did not change state (Joichiro). Fielding notes the request is still processed "at least partially", so the RFC states intent, not a guarantee.
- Readback overrides a deny status, and 3xx always reads back: [P] Doupé et al. CCS 2011 ("Fear the EAR": updates still executed after an authorization-failure redirect; 6.5 % of 18,127 Rails projects). For 401/403/404 this is evidence by analogy only.
- 2xx writes without readback → `needs_review`: [T] Q-17; [P] Pellegrino & Balzarotti 2014 (93.4 % of 909 outside-oracle violations were ordinary bugs).
- 2xx with no change can be intended: [A] Based on the assumption that a 2xx with no state change can be an intended mechanism (Joichiro); recorded as `ineffective_attempt`.

### 7.4 Expectation strength
| Expectation | `expectation.tag` | Effect evidence | Verdict |
|---|---|---|---|
| declared (inventory, human review, OpenAPI fact allowed by D2/D8) | `declared` | yes | `violation` |
| inferred strong-tier type rule (type user- or tenant-bound per §5.1; object created in the sequence by its owner) and the implicit-allowance check passes (§8) | `inferred_strong` | yes | `violation` |
| mined constraint (F5) or weak tier (no `medium` tier is emitted, Q-87) | `mined` | yes | `needs_review`, reason `likely_violation`, until `human_confirmed` |
| unknown | `unknown` | any | `needs_review` |
| any | (as above) | deny status, or no effect confirmed | `safe` (§7.3) |

**Closed tag list** (Q-43, accepted 2026-12-14): `expectation.tag` ∈ {`declared`, `inferred_strong`, `mined`, `unknown`}. `mined` covers every inferred expectation below the strong tier (mined F5 constraints and weak ownership rules). Where an expectation came from is a separate field, `expectation.source` (§5 element sources: `inventory`, `openapi`, `crawler`, `inferred_har`, `inferred_runtime`, `human_review`), so crawler-sourced elements (D8 field trace, DR40 allow cells) need no tag of their own: tag says how strong, source says from where. `likely_violation` is a `review_reason`, not a tag. Precision is reported per tag (§11).

Evidence: [P] Atlidakis et al. ICST 2020 (user-namespace rule flags cross-token access to a created resource without a policy file); [C] crAPI's shared product list and VAmPI's public book list are why the implicit-allowance check stays and why it compares fields against the public projection (§5.1); [A] based on the assumption that a resource created by one session and absent from every public or anonymous list is private to its creator. Mined F5 → review: [P] Pellegrino & Balzarotti 2014 (93.4 %); [T] principle 2. Precision is reported per expectation tag and per evidence level.

### 7.5 Pseudocode
```
for event in forwarded, complete, valid events of the run:
    family, flags   = classify_D7(event, model.access_policy, registry)      # 7.2
    expectation     = lookup(family, event, model)                           # 5.1-5.3
    if expectation is unknown:               verdict = needs_review
    else:
        effect      = effect_evidence(event, readbacks, level)               # 7.3
        verdict     = combine(effect, expectation.strength)                  # 7.4
    secondary       = secondary_classes(event, nonexistent_id_response)      # 8.2
    emit Finding(verdict, family, flags, evidence_level, model_version, probe_template, ...)
```

---

## 8. Evidence, secondary classes and review

### 8.1 Evidence per finding
Common to every family (`families.yaml` `evidence_common`): redacted `request` and `response`, `status`, `body_diff`, `before_after_state` (writes, deletes, transitions; n/a for reads), `test_actor`, `seed`, `action_id`, `timestamp`, `raw_body_hash` (before redaction), `request_fingerprint`, `response_hash` (normalized), `gateway_verdict`, `evidence_level`, `model_version`, `probe_template`, `secondary_families`. Plus the flags `provisional`, `tenant_unknown`, the `expectation` record (tag, source, status, tier; §7.4), and the family-specific items in §6.

Definitions (Q-44, accepted 2026-12-14; field names stay as frozen in families.yaml):
- **`seed`**: the identifier of the target's initial state the run started from (its start-state id, stored as `runs.seed_id`), e.g. the label of a seeded database, set by the tester in the configuration (`seed_id`); unset, it is `unlabeled-<run start, ISO UTC>`, so runs whose start state nobody named never compare as equal (Q-82). It is not a random-number seed (Phase 1 is deterministic and uses none), not a HAR or crawler seed (DR38), and not an inventory `seed_object`.
- **`action_id`**: `<sequence_id>:<step_idx>`, the zero-based position of the request in its probe sequence (step 0 is the first request of the sequence's prefix chain). It is unique within a run and identical across replays of the same sequence. The schema and the producer of each item are in `Architecture/oracle/README.md` (in-depth §10.4). [T] families.yaml.

### 8.2 Secondary classes
Reported separately, outside primary precision and recall unless the ground truth labels them: `ineffective_attempt` (2xx, no effect), `existence_leakage` (deny for an existing object distinguishable from the nonexistent-ID response, same actor), `wrong_401` (authenticated actor gets 401 where 403 or 404 is expected). For violation decisions 401, 403 and 404 stay equivalent. [T] D3, DR22.

### 8.3 Routed to `needs_review`
| Situation | Reduction |
|---|---|
| Implicit allowance (public-by-design objects) | Are the returned fields within the type's public projection (§5.1)? Was the object reachable through the actor's own legitimate traffic, in a public or anonymous list, or on an unsecured operation? Judge per method (read allowed, write denied is common) |
| Excessive exposure with OpenAPI-only field sets, `bulk_access`, sensitive-pattern hits | add `field_policy` to the inventory, or enable the crawler |
| Mined F5 constraints | confirm or reject once in the review queue |
| Writes at E1/E0 with 2xx | add a readback operation; check the footprint |
| Unknown permission, binding or tenant | add inventory hints; decisions are stored as reusable per-endpoint or per-resource-type policy |

---

## 9. Isolation without reset

Phase 1 assumes the target provides **no reset switch** (owner ruling 2026-12-14), and the pipeline must pass without one. Isolation modes: `fresh_objects` (default: plant per sequence, tag tool-created data, re-plant after effect; objects are left behind) and `read_only` (no writes are sent: S5 skips writes, S7 sends reads only; chosen by the tester in the configuration, e.g. when the S4 report shows no type can be planted; Q-86). Verdict logic does not depend on the mode. [T] DR11, DR21. [A] Based on the assumption that leftover tool-created objects do not change later verdicts, because each sequence creates and reads its own objects and footprints compare the state just before and just after one write.

Additional rules agreed earlier and kept:
- `auth` operation class (register, login, logout, token refresh, password reset); flows start at the first non-`auth` node; auth events are not test steps, except sign-up, which is also the create operation of the user type and is probed only by the F3-W sign-up template (§6, Q-42).
- Actor liveness check before tests (session valid, identity as frozen, not locked), by the actor's identity read (in-depth §5.5); failure gives `actor_unavailable`, never a verdict; a 401 to a live-believed actor triggers the check, and an expired session gives the step no verdict instead of a safe deny (DR47); in an app with no identity read, the actor logs in again, the first 401 gets no verdict and a second attempt is judged (Q-79); no wrong-credential probing of login endpoints (D2).
- `identity_risk` probes (touching role, tenant, owner or permission fields) get a post-probe identity check; an identity change after a probe is itself a finding.
- Benchmark runs start every configuration from the same initial state (lab-side).

[T] DR11, DR21, DR29; workflow v0.1 §12 (agreed in discussion).

---

## 10. Safety path (summary)

One outbound path through `client` (normalize → `decide()` → admission → write-ahead → send → response commit); runtime egress guard; serial execution; host/path/method allowlist (the gateway checks scope only, DR44); before calling `client`, each stage's send policy checks the effective tag against the stage's fixed set (`plant`, `classify`, `probe`); explicit `undocumented_policy`; no client follows redirects, every hop re-enters `decide()`; blocked requests are recorded with `gateway_verdict=blocked`; fail closed on audit failure. Crawler traffic uses the host-only `scope_only` profile with the unsafe-method guard and HAR-seed guards (S1b). Details in `architecture_indepth.md` §4–§5. [T] DR3, DR5, DR6, DR13, DR15, DR18, DR23, DR28, DR44.

---

## 11. Evaluation boundary

Ground truth (planted and benign cases, development vs held-out) is joined by the lab evaluator after execution; the tool never reads it. Metrics are owned by the evaluation workstream. Requirements from this workflow: exclude events whose `gateway_verdict` is not `forwarded`; report precision and recall per evidence level and per expectation tag; report `inferred` and `hybrid` runs separately. [T] DR16, Q-21.

---

## 12. Module scoping

| Module | Tag |
|---|---|
| Ingest, normalization, redaction | CORE |
| Inventory (with `business_rules`: bindings, role operations, field policy, safe-status overrides, partial state rules) | CORE |
| Analyzer (operations, fields, deps, flows, F3 candidates) | CORE |
| Planting with binding observations and the tenant-requirement check | CORE |
| Inference (GET-first, footprints, tags, state observations) | CORE |
| S6 assembly (access policy, allowed field set, state model, mined constraints) and freeze | CORE |
| Probe templates F1–F5 with owner baseline and object registry | CORE |
| Oracle (D7, §7.3, §7.4) | CORE |
| Safety path, evidence store, review queue | CORE |
| Crawler (seeded from HAR page loads) and field-access trace | OPTIONAL |

Deferred and dropped modules are recorded only in `decisions.md` §1.1. Build order is in `Architecture.md` §4.

---

## 13. Open items

| ID | Item | Where |
|---|---|---|
| O6 | Daikon and Waler citations are from knowledge; the owner is reading them before they are cited in the report | `related_works.md` G2, D7 |

Resolved on 2026-12-14: crawler permission discovery as an opt-in fallback (DR40, `crawler.api_permission_discovery`); F3-W at sign-up with throwaway identities and early cut-off (Q-42, §6); public projection by observation (DR39, accepted); egress-guard subprocess allowlist (Q-31: `allowed_executables`, empty by default, filled only by the crawl stage); `valid_request` (Q-39, accepted as proposed, §7.1); crawler unsafe-method guard (DR37, accepted); no reset switch assumed (DR11, §9); HAR as a seed source for the crawler (DR38, S1b). Resolved on 2026-12-13: `lint_against` (DR36, S7); crawler host-only scope (DR23, S1b). The Phase 1 cut line is set aside: delivery is best effort on the full pipeline (owner ruling).
