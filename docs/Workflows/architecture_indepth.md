# Architecture In-Depth: Module Details and Planning (v0.10)

Companion to `Architecture.md` (current design, kept clean), `decisions.md` (decisions, problems, open questions, rationale) and `workflow.md` (stage semantics, oracle rules). This file holds module internals, contracts and planning. Tags and status values are the same as in part 1. `docs/Taxonomy/families.yaml` is frozen and is the base every contract here must satisfy (DR32). Evidence labels [P] paper, [S] specification, [C] case, [A] assumption, [T] team decision are defined in `workflow.md`.

Contents: 1 common · 2 store · 3 spec loader and allowlist · 4 gateway engine (4.1 send policy) · 5 normalizer, client and egress guard · 6 inventory · 7 ingest · 8 analyzer · 9 model (oracle inputs) · 10 later modules (10.1 classification, 10.2 evidence levels, 10.3 secondary findings, 10.4 baselines and trust thresholds, 10.5 crawler, 10.6 finding schema and object registry) · 11 pipeline (11.1 stage interface, 11.2 run control: kill switch and throttle) · 12 config · 13 lab side · 14 boundary tests · 15 planning

---

## 1. `common` (L0) [CORE]

| File | Content | Note |
|---|---|---|
| `types.py` | `GatewayRequest`, `VerdictRecord` | frozen dataclasses |
| `hashing.py` | `sha256_hex`, canonical fingerprint, response hash | raw-body hash before redaction |
| `redaction.py` | `redact_payload`, `redact_log_text` | credential keys, JWTs, cookies, body labels |
| `ids.py` | event/run id generation | caller assigns `event_id` (idempotent append) |
| `config.py` | load and validate `gateway.yaml` | `undocumented_policy` required; fails closed |
| `logging.py` | per-target, per-component rotating logs, redaction filter | most recent run only |

Rules: dependency-free; the only package every other module may import. Logs are for debugging; evidence is the `events` table.
Planning: verify `redact_payload` against the test suite and add the hash-before-redact test before any capture.

---

## 2. `store` (L1) [CORE]

Separate database file from the target's. Append-only events; WAL mode; all SQL inside `Store`; no generic `query(sql)`.

**Tables:** `schema_version`, `runs` (isolation_mode, allowlist/config hashes, seed_id, queue_stats), `actor_sessions` (labels only, never tokens), `events` (request side), `event_responses` (response side, merged by the adapter), `model_versions` (immutable), `findings`.

**Event fields:** run/workflow/sequence/step ids, ts, origin (`system | crawler | import`; `runtrace` imports arrive as `import`), actor, operation_id, method/host/path/query, gateway_verdict/reason/rule_id, valid_request, redacted request/response, `raw_body_hash`, `request_fingerprint`, `response_hash`, `normalized_hash` + `normalization_version`, before/after state hashes, case_id (import only, see §13), tag, undocumented, source_file, metadata.

**Store rules**
1. Callers assign `event_id`; append is idempotent on it.
2. Events and model versions are append-only; `put_model` raises on an existing version.
3. The store receives only redacted events; hash-before-redact is enforced in the normalizer and `client`.
4. Timestamps ISO UTC; bodies size-capped; parameterized SQL only.
5. Events return in insertion order within a run.

**`StoreWriter`** (durable write path used by `client`)
- Write-ahead: the request-side event is committed **before** the request is sent; if it cannot be committed within `audit_timeout_ms`, the request is not sent (gateway block `audit_unavailable`). The response side is committed before the caller receives the response.
- A crash between the two leaves an event with no response row, reported as `incomplete`; the oracle excludes it and the run summary counts it.
- Group commit: one writer thread drains up to `batch_max_events` or `batch_max_ms` in one transaction, then resolves each caller's future.
- Backpressure: pressure = max(events/queue_max_events, bytes/queue_max_bytes). Below 0.5 normal; 0.5 to 0.9 push a `congestion` signal to the run control (DR43, §11.2; the writer no longer scales the rate itself); above 0.9 also pause forwarding with a bounded local wait; unhealthy writer or commit over timeout fails closed (the request is not sent) and marks the run `degraded`; after `run_control.writer_retries` consecutive failures the writer pushes `stop(writer_unhealthy)` and the run is aborted (DR43, Q-60). Nothing is dropped.
- Durability: WAL `synchronous=NORMAL` (process-crash safe); `FULL` for power-loss safety.
- Reads use a pooled read-only connection; the pipeline calls `flush()` before evaluating a probe.
- Shutdown: stop forwarding, drain with timeout, close. `runs.queue_stats` records high-water marks, seconds throttled/paused, write failures, incomplete events, dropped (must be 0).
- Tests: crash simulation (every acknowledged event present), forced queue-full, flush read-after-write, idempotent retry, concurrent producers.

Planning: done. Remaining: export of normalized JSONL for coverage (execution-log schema, hash naming).

---

## 3. `spec/loader` and `allowlist` [CORE]

**Loader.** OpenAPI 3.x JSON/YAML → `NormalizedSpec` / `NormalizedOperation` (operation_id, method, route template, parameters, request body, response schemas, servers, security, tags). Local `$ref` only; external refs, cyclic aliases and duplicate keys fail closed; recursive schemas stay finite.

**Allowlist builder.** Spec operations + `config/<target>/gateway.yaml` → `allowlist.generated.json`: entries (documented ops, `allow`, `destructiveness`, `tags`, `source`), scope, `undocumented_policy`, `approved_patterns`, `extra_methods` (config-declared, kept visibly separate), budgets, destructiveness policy, and `allowlist_hash`. Generated per run, versioned, never hand-edited, copied into the run folder.

Rules: OpenAPI presence documents an operation; it never authorizes a write. Learned tags are not written into the allowlist; they live in `tags.json` (DR21). Override keys: `operation_id` or `"METHOD /path"`.

---

## 4. `gateway` engine (L3) [CORE]

`decide(request, *, allowlist, config, profile="strict") -> Verdict` is a pure function with no network code. It is a **scope gateway** (DR44): it forwards a request only if the request is in scope and in the allowlist. It does not decide whether a destructive operation should be sent; that is decided before the request reaches the gateway (§4.1). Order of checks: unknown profile → block; missing allowlist (`strict`) → block; non-canonical path → block; kill switch (from the run-control snapshot) → block; host scope; under `scope_only` stop here and forward; documented-operation match (entries, then `extra_methods`); undocumented policy; `allow: false`; dry-run; forward. Budgets are checked by `client` right after `decide()` (`budgets.py`).

**Rules**
- **Direction.** Every outbound request is checked. Inbound responses are passed (size/time caps, decompression limits, redaction still apply; content is untrusted data). Human capture in external tools is outside the gateway.
- **Redirects.** A 3xx is passed, but each next hop is a new outbound request and re-enters `decide()`. No client follows redirects by itself.
- **Blocked requests.** Never sent; caller gets an immediate gateway-marked response (`X-Gateway-Verdict: blocked`); event stored with verdict and reason; counted separately; not safety violations. The safety KPI counts requests that reached the upstream outside the allowlist.
- **Undocumented paths.** `undocumented_policy`: `block` | `hold` (forward only if a specific pre-approved pattern matches; no `*` wildcard) | `allow_and_flag`. No default.
- **Verdict metadata.** A forwarded or dry-run verdict carries the matched `operation_id`, `route_template` and the destructiveness declared for that operation, so `client` can fill the event; the declared tag is information, never a reason to block.
- **No tag or approval gate.** The gateway reads neither `tags.json` nor `approval_scopes`, and ignores any approval header (DR15, DR44).
- **Policy profiles.** `strict` (default, used by `client`): host scope plus the operation allowlist. `scope_only` (crawler, DR23): host and port scope, redirect re-check, budgets, kill switch and audit; no path or operation allowlist (pages and assets are not API operations). The crawler's unsafe-method guard (DR37) runs in the crawler before it calls `client` (§10.5).
- **Out of reach.** Requests the target makes on its own (SSRF, webhooks) never pass the gateway; control by lab network isolation (Docker network, OPNsense) and record it in the threat model.

### 4.1 Send policy (planner side, DR44)

Whether an operation may be sent is decided by the stage that plans it, before it calls `client`. `src/inference/send_policy.py` holds the two functions every traffic stage uses:
- `effective_destructiveness(declared, learned)`: declared in `gateway.yaml` (human, not exhaustive), then learned in `tags.json` (classification, §10.1), else `unknown`; if the two disagree the more restrictive wins and the conflict is reported (Q-19). The allowlist stays immutable per run; events record the allowlist hash and the tags hash they ran under.
- `may_send(method, tag, stage, approval_scopes)`: a safe method (GET, HEAD, OPTIONS) on a `read` operation is sent; any other operation is sent only if its effective tag is in the stage's `approval_scopes` entry (DR10, granted by run configuration, never by a header). The classification stage may send `unknown` writes (DR21); the probe stage may send only enabled tags.
- Crawler requests use `src/capture/unsafe_guard.py` instead: write budget, destructive-token block and `crawler.unsafe_methods` for methods other than GET, HEAD and OPTIONS (DR37).

Because the gateway no longer catches a write that skips this check, each traffic stage gets a test that it calls the send policy (or the crawler guard) before `client` (§14).

Planning: the engine is fail-closed (missing allowlist, undocumented operation, kill switch); keep those tests as regressions; header-based approval is dropped; the kill switch is read from the run-control snapshot the client passes in (DR43, §11.2) instead of an environment variable fixed at startup (PR-4), so a run can be stopped while in progress; `decide()` stays pure. Request caps stay in `budgets.py`; `rate_per_second` becomes the ceiling of the AIMD rate, and pacing moves to `client`.

---

## 5. `proxy/normalizer` and `client` (L3) [CORE]

### 5.1 Normalizer (`src/proxy/normalizer.py`)
Pure, syntax-only, fails closed; makes no allowlist decision.
- Canonicalize: lowercase scheme/host, strip default port, reject userinfo, uppercase method, lowercase header names, reject conflicting `Content-Length`/`Transfer-Encoding`.
- Path: reject dot segments, encoded variants, null bytes, control characters instead of rewriting (a non-canonical match is a bypass); result is a `blocked` event with reason `non_canonical`.
- Hashes (raw-body hash, canonical fingerprint) computed here, before redaction.

### 5.2 Gateway client (`src/client/gateway_client.py`)
The only HTTP client in the codebase; fixed in-scope base URL; acts as a TLS **client** only. The API is async (the writer is async); the transport is stdlib `http.client`, which never follows redirects by itself.
0. read the run-control snapshot (DR43, §11.2); wait for the next send slot (`1/rate`, or the Retry-After hold if later);
1. normalize → `decide()` (the snapshot's `stopped` feeds the kill-switch check);
2. on `forwarded`, the gateway returns an admission token;
3. write-ahead commit of the request-side event;
4. re-read the snapshot; if `stopped`, do not send (the step is committed with `response_complete = false` and `metadata.not_sent_reason = kill_switch`); else send; the send function accepts only a request carrying an admission token;
5. commit the response side; classify the response and push a signal if it is one (§11.2); then return the response.

Rules: at most one request in flight (serial execution, DR28); a `profile` argument selects `strict` (default) or `scope_only` (crawler only, DR23); no automatic redirects; assert the prepared URL equals the canonical URL (some libraries re-encode); a boundary test fails if any module outside `src/client/` imports `requests`, `httpx` or `urllib`; actor, run, sequence and step identity are attached by the caller's run context, never taken from request headers; `client` does not decide whether an operation may be sent (the caller has already asked the send policy, §4.1).

Tests: redirect to an out-of-scope host is blocked at the next hop; approval headers have no effect; audit failure means no request sent; prepared URL equals canonical URL.

### 5.3 TLS
The client is the only TLS endpoint; no CA to install; nothing terminates TLS. A self-signed lab certificate is trusted explicitly via `tls.upstream_trust`; if verification must be relaxed, restrict it to the in-scope lab host in config. A plain-HTTP lab port may be used for early tests; TLS is still completed in Phase 1.

### 5.4 Runtime egress guard (`src/client/egress_guard.py`, DR18)
Purpose: make "one outbound path" true at runtime, so a stray `requests` import, a bug or a shell call cannot reach the target.
- **Install:** `pipeline.runner` installs it before any stage runs, using a Python audit hook (`sys.addaudithook`). Traffic stages refuse to start unless `egress_guard.is_active()` is true; the run record stores `egress_guard: active`.
- **Rule:** a `socket.connect` is allowed only while a context variable set by `GatewayClient` marks an admitted request, and only to the host and port in that admission. Subprocess, `os.system` and `exec` events are denied unless the executable is in `isolation.allowed_executables`, which is empty by default and filled only by the crawl stage from config (Q-31, accepted 2026-12-14).
- **Violation:** raises `EgressViolation`, is logged, counts in `runs.queue_stats.egress_violations` (expected 0), and aborts the run (fail closed).
- **Limits:** in-process only; native extensions or another process can bypass it. It guards against bugs and accidental imports, not a hostile process. Defense in depth is optional: container network rules or OPNsense egress rules, recorded in the threat model.
- **Not in scope:** the lab recorder and RunTrace run in a separate process outside the system.
- **Tests:** a module importing `requests` and connecting directly raises; the client path passes; an admission for host A cannot connect to host B; `curl` via subprocess is denied; a raw thread without the admission context is denied.

Planning: next module after `ingest` and the analyzer start; it is on the critical path for the Phase 1 baselines (§15).

---

## 6. `inventory` (L2) [CORE, next]

**In:** `config/<target>/inventory.yaml`.

```yaml
hosts: [{base_url: ..., allowed_paths: [...]}]          # feed scope and the allowlist
actors:
  - label: alice
    role: customer            # optional, may be unknown
    tenant: tenant_a          # optional
    identifiers: [alice@lab, u-101]                     # for HAR attribution
    sessions:                 # sessions available for this actor (several allowed)
      - {session_id: alice-1, credential_source: env:ALICE_PW_1}
      - {session_id: alice-2, credential_source: login_flow}
  - label: anonymous
seed_objects: []              # optional, declared only
business_rules:               # OPTIONAL (DR31); tester-authored
  object_bindings:
    - {resource: cart,     id: cart_id,     bound_to: user,   owner_field: user_id}
    - {resource: document, id: document_id, bound_to: tenant, tenant_field: tenant_id}
    - {resource: product,  id: product_id,  bound_to: public}
  role_operations:
    customer: {exhaustive: false, allow: [get_cart, add_to_cart, get_order]}
    admin:    {exhaustive: true,  allow: [get_cart, get_order, delete_user]}
  field_policy:               # D8 source (1); Phase 1 (DR31 amended, 2026-12-13)
    - resource: order
      read:  {customer: [id, items, total, status], staff: "*"}
      write: {customer: [items, shipping_address], staff: [status]}
      exhaustive: true        # false: unlisted fields are unknown, not denied
  safe_status_overrides:      # D3 "unless": extra deny statuses per operation
    get_order: [400]
  state_rules:                # optional and partial; overrides mined constraints (DR35)
    - resource: order
      state_field: status
      transitions: [{op: ship_order, from: [paid], to: shipped}]
      invariants: [{id: refund_le_paid, condition: "refunded_total <= paid_amount"}]
```

**Out:** `Inventory` object; `resolve_actor(headers | token) -> (actor, session) | unknown` (token decoded in memory, never persisted).

**`business_rules` semantics**
- Authority: tester-provided; elements enter the model as `human_confirmed`, source `inventory`.
- Unlisted means unknown, not deny, unless the role declares `exhaustive: true`. Object types not listed are unknown.
- Used by S6 to assemble `model_vN` (§9): `object_bindings` and `role_operations` → `access_policy`; `field_policy` → `allowed_field_set` (D8 source 1); `safe_status_overrides` → the D3 exception; `state_rules` → `state_model` (declared transitions and invariants, which override mined constraints). Also used by planting and probe selection. Without it the system works from inferred rules, and ambiguous cases go to `needs_review` (D6).
- All keys are Phase 1 and optional; unknown keys are preserved, not dropped.
- Effect on precision is a hypothesis: compare runs with and without hints.

**Recording and leakage control:** the run record stores `inventory_hash` and `hints_hash`; `policy_source` is derived (`inferred` without hints, `hybrid` with). Hints for lab apps are authored independently of the ground truth (`access_policy.yaml`, flags, planted cases) and never reference planted flaws. The evaluator reports hybrid runs separately and does not score RQ1 inference on them.

**Invariants:** no secrets in the file; credentials resolved from env or an untracked `.env` at use time; an `anonymous` actor always exists (D2); the system runs with the optional section absent.

**Tests:** unknown token gives `unknown`; secrets never logged; anonymous always present; conflicting identifiers rejected; unlisted operation stays unknown for a non-exhaustive role and is a deny only for `exhaustive: true`; same for unlisted fields under `field_policy`; hints change `policy_source` and `hints_hash`; unknown keys preserved.

---

## 7. `ingest` (L2) [CORE, next]

**Adapters** (`src/ingest/`): each is a pure parser from one format to a common record `ImportedExchange` (method, URL, raw request, raw response, timestamp if present). A shared stage then computes the raw-body hash, redacts, attaches the actor, and stores the event with `origin=import`, verdict `imported`. Only the HAR adapter exists; the adapter interface keeps the shared stage format-independent. Format detected by content sniffing; unknown formats rejected.

**Steps:** defensive parse (size limit, no execution) → map each entry to an `operation_id` by template match (undocumented → null) → attribute actor via the inventory (fallback: one actor per file) → reject the file if lab-only headers (`x-lab-*`) are present → drop any `_fieldAccess` extension (only the system's own crawler trace is a D8 source; counted as `ignored_extension`) → hash, redact, store → when `crawler.enabled`, write `crawl_seeds.json`: per actor, GET entries answered with `text/html` plus HAR `pages[]`, in-scope hosts only, URLs matching `blocked_unsafe_tokens` or carrying `seed_drop_query_params` dropped, deduplicated by URL template, capped by `max_seed_urls`; no cookie, header or token is copied (DR38).

**Reports:** HAR coverage (operations, parameters, actors observed), unattributed entries, rejected entries. Operations with thin coverage get low-confidence tags and footprints downstream.

**KPIs:** imported events are excluded from oracle verdicts and from the forwarding and safety KPIs (DR9); they count toward HAR coverage and model inference.

**Ordering note:** manual or RunTrace capture mutates the app. Capture on a freshly seeded state where the environment allows it; otherwise record in the run record that the system starts from a post-capture state (no reset is assumed, DR11).

Tests: oversize HAR rejected; HAR with lab headers rejected; hash equals the unredacted body hash; idempotent re-import; unknown actor excluded from actor-specific inference; fixture HAR from each source (DevTools, Burp, recorder) to check export fidelity.

---

## 8. `spec/analyzer` (L2) [CORE, next]

All stages read the `NormalizedSpec` and imported events only. They read no policy or ground truth. Output is deterministic (stable ordering and IDs). Heuristic lists and ranking weights are frozen on development apps before any held-out run.

| Stage | Artifact | Content |
|---|---|---|
| a. Operation inventory | `operations.json` | operation, auth requirement, params, schema refs, class `auth` vs `business`, `observed_in_har` |
| b. Field classifier | `fields.json` | per resource schema: `user_writable`, `server_controlled`, `ownership_bearing`, `sensitive_candidate`, each with its signals; also the mass-assignment candidate list |
| c. Dependency graph | `deps.json` | edges `producer.op.field → consumer.op.param`, `source` (`openapi_link`, `name_type`, `har_observed`), `confidence` |
| d. Flows and prefix chains | `flows.json` | observed flows from HAR (deduplicated by operation sequence); no tool-side declared workflows (DR30 amended); plus `prefix(op)`, computed on demand: the shortest dependency-satisfying chain that reaches an operation, preferring higher-tier edges, deterministic tie-breaks (DR30) |

**F3 candidates** (`f3_candidates.json`): ranked candidate list for F3-W and F3-R probes (workflow §4 S2). HAR fields, undeclared fields, write-only asymmetry and cross-actor differences only rank candidates; they never define the allowed field set (D8).

**Field-classification signals** (workflow S2): response-only fields; `readOnly`/`writeOnly`; undeclared fields seen in HAR; `additionalProperties` open; name patterns (`role`, `is_admin`, `owner_id`, `tenant_id`, `price`, `balance`, `status`, `verified`, `discount*`, `*_internal`); per-actor presence differences; write-only asymmetry.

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
- **When:** only in the build phase (HAR analysis in S2, runtime feedback in S4 and S5). The graph is frozen at S6; probes never update it.
- **Audit:** refuted edges stay in `deps.json` with a reason and are retested in the next run. The report lists pruned edges and the flows lost, because over-pruning causes false negatives.

Tests: recursive schema stays finite; cycles handled; identical inputs give identical bytes; HAR edge beats a name-match edge; prefix chains are deterministic; observed flows are deduplicated.

Planning: stage a is mostly the loader plus a classifier; start with c (highest dependency on `ingest`), then b, then d.

---

## 9. `model` (L4): oracle inputs, assembled at S6 [CORE, later]

S6 is traffic-free. It reads analyzer artifacts, S4/S5 observations, the crawler trace (if any) and the inventory, and writes an immutable `model_vN` whose sections are exactly what the `families.yaml` oracle types require (DR33). Semantics, evidence and thresholds: `workflow.md` §5.

**Element record:** `value`, `source` (`inventory | openapi | crawler | inferred_har | inferred_runtime | human_review`), `status` (`inferred | probed | human_confirmed | rejected`), `support` {objects, sessions, actors}, `evidence` [event ids]. Declared beats inferred; inventory beats OpenAPI; conflicts are listed, never resolved silently.

| Section | Contents | Required by |
|---|---|---|
| `actors` | labels, sessions (references only), role, tenant | all |
| `access_policy.operation_permissions` | (actor context, operation) → `allow / deny / unknown`; deny only from inventory (exhaustive roles) or OpenAPI `security` for anonymous; inferred cells are allow-only, ≥ 2 sessions | `differential_authorization`; D7 for every family |
| `access_policy.object_bindings` | per resource **type**: `user`, `tenant` flags, `unknown`; tenant-bound only when creation requires a tenant (tenant rule, DR33); plus `public_projection` per (type, list operation): keys of the list entry carrying a planted object's ID, minus sensitive-pattern fields; `inferred`, reviewed (DR39) | F1, F4 |
| `access_policy.ownership_rules` | per type: owner field, tenant field or tenant path parameter, rule tier (strong, medium, weak → `visible_to`) | F1, F4 |
| `access_policy.safe_status_overrides` | per operation, from the inventory only | D3 |
| `allowed_field_set` | (operation, actor context, R/W) → field set + `allowed_field_source` (`inventory`, `crawler`, `openapi`); frozen sensitive-pattern list | `property_policy_diff` |
| `state_model` | state variables per type; observed edges; declared `state_rules`; mined constraints (`allowed_from`, `precedes`, `single_use`, `final`, optional value bounds) with support and status | `state_invariant` |
| `conflicts` | declared vs inferred disagreements | review queue |
| `normalization_version`, `tags_hash`, `allowlist_hash`, `hints_hash` | reproducibility | all |

**No object instances.** Objects are created during S7 (fresh per sequence), so instance facts (creator, tenant, state, producing event) live in the run-scoped object registry (§10.6), which is evidence, not model. The ownership tiers describe how reliable a type's rule is; an object created inside a probe sequence is strong by construction. [T] principle 3, DR21; Joichiro 2026-12-13.

**Review before freeze.** Mined F5 constraints and inferred bindings are written to the review queue at S6. Entries the tester accepts become `human_confirmed` in the next model version (`vN+1`, reason `review`).

- **Element lifecycle:** `inferred → probed → human_confirmed | rejected`. Inventory elements start as `human_confirmed`, source `inventory`.
- **Freeze:** `model_vN` is immutable; the oracle reads only a frozen snapshot; any change makes `vN+1` with a reason.
- Tests: duplicate version raises; weak evidence never becomes `owned_by`; probes cannot write to a frozen model; inferred permission cells are never `deny`; a type with an observed tenant-less instance is never tenant-bound; a returned field outside the type's public projection is never implicitly allowed; `field_policy` outranks crawler and OpenAPI sources; a declared `state_rules` entry overrides a mined constraint; no instance data appears in `model_vN`.

---

## 10. Later modules (summary; semantics in `workflow.md`)

| Module | Summary | Key rule |
|---|---|---|
| `planting` | HAR-template replay per actor; producer-consumer chains from `prefix(op)`; runtime-feedback expansion; report `unplanted` operations | do not guess; planting counts toward budgets |
| `inference` | GET-first classification; effect footprints (the object's own GET and its collection endpoint, DR26); normalized hashing and a flat path-level JSON diff (DR25); destructiveness tags (`read, create, mutate, advance, terminal, session_affecting, unknown`) | unknown operations classified on sacrificial objects, reset not required (§10.1); never mask ownership, tenant or state fields |
| `probes` | F1–F5 template mutation; every probe sequence starts with the owner's own request, which gives the allow baseline (§10.4); writes the object registry (§10.6); sets `probe_template` on every event | every mutating probe on fresh objects; no free-form payloads |
| `oracle` | D7 family classification, then differential, property-policy and state-invariant verdicts from effect evidence (§10.2) and expectation strength (`workflow.md` §7.4) | judges only `forwarded`, complete, valid events; every verdict carries an evidence level; `provisional` and `tenant_unknown` flags per D7; 2xx without confirmed effect is `ineffective_attempt` only when a readback confirms no change (§10.2) |
| `control` | file-based review queue (`review_queue.json`; decisions stored as reusable per-endpoint or per-resource-type policy) and a kill-switch control file the gateway reads at runtime | file-based; no web UI |
| `capture` (crawler) | optional HAR capture assistant for apps with a frontend | every request fulfilled through `client`, scope-only profile, runs only when `crawler.enabled` (§10.5); capture evidence only |

---

## 10.1 Classification of unknown operations (DR21)

Goal: tag every operation by observed effect without depending on a reset feature.
1. **Declared first.** Highly destructive operations can be pre-declared in `gateway.yaml` (`operation_overrides`: `destructiveness: terminal | session_affecting`, `classification: skip`) before the allowlist is built.
2. **Suspected tags.** Operations not declared get a suspected tag from method and name tokens (`DELETE`; `delete, remove, destroy, terminate, reset, wipe, purge, logout, password, credential, token, role, deactivate, cancel, createdb, init, seed, populate, setup`; `/me`). Suspected tags order the work; they never skip an operation by themselves.
3. **Order.** GET first, then creates, then mutate and advance, then suspected-destructive operations last, one at a time.
4. **Sacrificial objects.** Each unknown operation runs once on a fresh object created for it, never on seed objects, the actor's own account or credentials, or objects shared with other tests. Cost counts toward budgets.
5. **No creatable target** (for example `/me`, system-level operations such as [C] VAmPI's unauthenticated `GET /createdb`, which creates and populates the database): skipped and reported as `skipped_by_config` unless allowed per operation (decision Q-18).
6. **Stop on surprise.** If an operation changes objects outside the sacrificial one, tag it `terminal`, run an actor liveness check, and abort the stage with `actor_unavailable` if liveness fails.
7. **Scope.** The classification stage has its own approval scope (`classify`); the send policy (§4.1) lets it send `unknown` writes and refuses them in probes. The gateway does not check tags (DR44).
8. **Result.** `tags.json`, a versioned, hashed artifact kept separate from the allowlist; the send policy reads it as an overlay (§4.1); events record the allowlist hash and the tags hash they ran under (decision Q-19, DR21).
9. **Without reset.** Objects touched with observed effect are re-planted (`fresh_objects`); no reset switch is assumed (DR11).
Accepted risk: irreversible effects outside object state (counters, emails) are possible; the target environment is authorized and disposable.

---

## 10.2 Evidence levels and the response-only fallback (DR20)

Readback comes from the API: the affected party's own GET, an echo of the new state in the write response, or a related read. Only when none exists does the oracle fall back to the response.

| Level | Evidence |
|---|---|
| E3 | readback shows the effect or its absence (non-volatile fields, 404 after DELETE) |
| E2 | a related read (collection endpoint or count) reflects the change or its absence |
| E1 | response only: non-owner response compared with the owner's baseline response from the same sequence |
| E0 | status only |

Verdict by response class and level (DR34; full evidence in `workflow.md` §7.3):

| Response class | E3 / E2 | E1 | E0 |
|---|---|---|---|
| 401 / 403 / 404 (or declared override) | safe; a readback that shows a change → violation | safe | safe |
| 2xx | change → violation; none → safe + `ineffective_attempt` | reads: target data in body → violation, else safe + `ineffective_attempt`; writes, deletes, transitions → `needs_review` (Q-17) | `needs_review` |
| 3xx | judged on the final hop; a readback is taken when available | same | same |
| 5xx, other 4xx | change → violation; none → safe | reads: data in body → violation, else safe; writes → `needs_review` | writes → `needs_review`; reads → safe |

E0 is never a violation (D6). A deny status is safe without readback, based on the assumption that a denied request changed no state ([S] RFC 9110; [A] Joichiro); when a readback exists it is still taken and overrides the status ([P] Doupé et al. CCS 2011, by analogy for 401/403/404).

Comparison inputs for E1: status, normalized body hash, body-key set, length band, and the owner-versus-non-owner difference. Literature on web access control reports high error rates for response-based oracles on modifications, so every finding keeps its level and precision and recall are reported per level, with benign twins measuring the false-positive rate at each level.

---

## 10.3 Secondary finding classes (DR22)

Recorded as findings with `class=secondary`; reported separately and excluded from the primary precision and recall unless the ground truth labels them.
- `ineffective_attempt`: 2xx without effect (hardening observation).
- `existence_leakage`: the denied response is distinguishable from the nonexistent-object response for the same actor (the F1/F4 templates include one request on a nonexistent id for the same actor).
- `wrong_401`: an authenticated actor receives 401 where 403 or 404 is expected.
For violation decisions 401, 403 and 404 stay equivalent (D3).

---

## 10.4 Baselines and trust thresholds (DR24)

Evidence compares status and body against a baseline that the probe sequence produces itself.
- **Owner baseline per probe.** Every probe sequence starts with the owner's own request on the target object, giving the allow response. The non-owner response is compared with it (status, normalized body hash, body-key set, length band, ownership-index match).
- **Volatile fields.** The owner reads the object twice; fields that differ between the two reads are masked in comparisons. This lives in `inference` and the readback logic, not in a separate stage. If the two reads differ in a way that cannot be masked, the operation is `baseline_unstable` and its write verdicts go to `needs_review`.
- **Deny responses are never required.** Violations are judged by baseline match or by the target's data appearing in the body. If the non-owner response is indistinguishable from the owner's and carries no distinguishing data, the evidence level is E0.
- **Anonymous and nonexistent requests** are ordinary steps of the F1, F2 and F4 templates, not a separate phase.
- **`valid_request`**: the lab harness defines it for lab traffic, but the tool may not read lab labels (DR16). A tool-side definition for system probes is accepted (Q-39, `workflow.md` §7.1). No malformed-input probes are needed either way.
- **HAR trust levels per operation:** high = at least two observations from two sessions or actors with consistent response shape, or one observation plus runtime confirmation; medium = one observation plus successful planting; low = spec only. Low-trust tags default to `unknown` and write verdicts go to `needs_review`. Report the counts per level. Thresholds are tuned on development apps only and frozen before held-out runs (Q-10).
- **Metric:** distribution of verdicts by evidence level (E0 to E3) and share of probes with a stable baseline.

---

## 10.5 Crawler (optional capture assistant, DR23)

- **Purpose:** produce HAR with `_actor` and `_fieldAccess` extensions from a live UI. The field-access trace feeds the frontend-derived allowed-field-set oracle for excessive data exposure (F3-R). Used only where an app has a frontend.
- **Permission discovery (DR40):** with `api_permission_discovery: true`, every crawler event records the rendered page and UI action that triggered it; S6 turns exercised 2xx calls into inferred `allow` cells for roles without an exhaustive inventory list (≥ 2 sessions, reviewable); rendered-only controls get `ui_visible`; bundle-only routes are discovery only. Config validation rejects the switch without `crawler.enabled`.
- **Switch:** `crawler.enabled` (default false). When false the crawl stage is skipped and recorded as `skipped_by_config`.
- **Order and seeds (DR38):** the crawl stage (S1b) runs after `ingest` and before the analyzer. Each actor's crawl starts from its entries in `crawl_seeds.json` (HAR page loads filtered by `ingest`, §7), visited with GET under the actor's inventory session, then explores as before. HAR API calls and unsafe-method entries are never crawler seeds; they are planting templates under the `strict` profile.
- **Design: a producer, not a network client.** The crawler lives in `src/capture/` and depends on `client`. A Playwright route handler, registered for every request, normalizes the browser request, sends it with `client` under the `scope_only` profile, and fulfils the browser with the response. The browser never opens its own connection to the target, so every crawler request is guarded before it is made. The gateway engine stays pure (DR3); merging the crawler into it is not needed.
- **Policy:** `scope_only`, host-only (owner ruling 2026-12-13): host and port must match `scope.in_scope_hosts`; no path allowlist; unsafe methods also pass the crawler's own guard before `client` is called (`capture/unsafe_guard.py`: write budget, destructive-token block, `crawler.unsafe_methods`, DR37, DR44); every redirect hop is checked: the handler follows fetch and XHR redirects itself through the sender (each hop audited, loop cap), answers navigation redirects with a meta-refresh page so the next hop is a fresh browser request, and aborts 307 and 308 (DR23, Q-30), budgets, kill switch and audit apply. No operation allowlist, destructiveness gate or approval.
- **Backstop:** the browser is launched with every host blocked (Chromium host-resolver rules mapping all hosts to not-found), since nothing should need a real connection. Verify in the spike (Q-29) that fulfilled navigation and XHR still work under that rule.
- **Limits:** the browser's parallel requests are serialized through the client (DR28), so page loads are slower. WebSockets, server-sent events and streaming are unsupported and blocked or recorded as failures. Service workers are blocked. CORS preflights are answered by Playwright itself, so no OPTIONS request reaches the server. Whether `Set-Cookie` from fulfilled responses is applied by the browser must be confirmed in the spike. If the approach proves unworkable, fall back to decide-and-continue (the browser sends after a check) and record the weaker guarantee in the threat model.
- **Events and trace:** events are written by `client` with `origin=crawler`; they are capture evidence like imports, used for inference and coverage, never as probe evidence. The field-access trace is written directly as `field_access.json` in the run folder (keyed by actor, route, endpoint); it does not go through `ingest`, which drops `_fieldAccess` from imported HAR.
- **Safety KPI (Q-23):** 100% of crawler requests pass through `client`; zero requests to out-of-scope hosts. The operation-level KPI applies to strict-profile traffic only.
- **Accepted risk:** UI actions can mutate state without a destructiveness gate. Mitigations: dedicated crawl identities, fresh objects, request cap, kill switch, crawl before classification and probes, HAR seeds limited to filtered GET page loads, isolation mode recorded.
- **Egress guard:** crawler requests are admitted by `client`. The browser process is outside the in-process guard, which is why the host-block backstop exists.

---

## 10.6 Finding schema and object registry

**Object registry** (run-scoped, written by `probes`, read by `oracle`; evidence, never model): per created object `object_id`, `resource`, `creator_actor`, `creator_session`, `tenant`, `state` after each step, `producing_event_id`, `sequence_id`. Supplies `object_id_origin`, `actor_tenant_id`, `object_tenant_id` and the from-state of `attempted_edge`.

**Finding** (one per judged event, `oracle` → store, review queue, evaluator export). The evaluator-facing form is frozen as `finding` 1.0.0 in `docs/Contracts/README.md` (DR41, Q-45 to Q-50), together with `run.json`, `Event` and the vocabularies; that file is normative for field names and types, this table for producers. The object registry stays provisional (0.x):

| Field | Producer | Note |
|---|---|---|
| `finding_id`, `event_id`, `run_id`, `sequence_id`, `action_id`, `timestamp`, `seed` | oracle, client, pipeline | `action_id` = `<sequence_id>:<step_idx>`; `seed` = the run's start-state id (`runs.seed_id`), never an RNG seed (Q-44, `workflow.md` §8.1) |
| `verdict` | oracle | `violation`, `safe`, `needs_review` (D6) |
| `review_reason` | oracle | e.g. `likely_violation`, `unknown_expectation`, `bulk_access`, `sensitive_pattern`, `write_without_readback` |
| `family`, `subtype`, `secondary_families` | oracle (D7) | D1 |
| `provisional`, `tenant_unknown` | oracle (D7) | flags |
| `expectation` {tag, source, status, tier} | oracle from `model_vN` | `tag` closed: `declared`, `inferred_strong`, `mined`, `unknown` (Q-43); per-tag precision |
| `evidence_level` | oracle | E3–E0 |
| `linked_secondary_findings` | oracle | ids of the separate `class=secondary` findings (§10.3) raised on the same event |
| `model_version`, `probe_template`, `test_actor` | probes, model | |
| `expectation_missing` | probes (lint, DR36) | true when the `lint_against` check failed; the verdict is then `needs_review` |
| `isolation_mode` | pipeline | `fresh_objects` or `read_only` |
| `gateway_verdict`, `raw_body_hash`, `request_fingerprint`, `response_hash`, request/response (redacted), `status`, `body_diff`, `before_after_state` | client, store | `evidence_common`; `before_after_state` n/a for reads |
| F1: `owner_baseline_response`, `test_actor_response`, `object_id_origin`, `nonexistent_id_response` | probes, registry | |
| F2: `role_matrix_cell` | `model_vN.access_policy` | the deny cell and its source |
| F3-R: `returned_field_set`, `allowed_field_set`, `allowed_field_source`, `sensitive_pattern_hit` | probes, model | |
| F3-W: `request_body`, `readback_before`, `readback_after`, `allowed_field_source` | probes, model | |
| F4: `actor_tenant_id`, `object_tenant_id`, `list_contents`, `nonexistent_id_response` | inventory, registry, probes | |
| F5: `attempted_edge`, `violated_invariant` (constraint id and status) | probes, registry, model | |

Store impact: needs a typed `findings` table and an evidence table (PR-8).

---

## 11. `pipeline` (L7) [CORE, thin first]

**Stage contract:** `def stage(ctx: RunContext) -> StageResult`. A stage reads inputs from the store or run folder and writes outputs there. Stages never call each other, so each is runnable and testable alone, and checkpoint/resume becomes possible later.

**Stage registry (reads → writes; traffic?)**

| Stage | Reads | Writes | Traffic |
|---|---|---|---|
| ingest | HAR, inventory | events (import), actor map, `crawl_seeds.json` | no |
| crawl (optional, S1b) | config, inventory, `crawl_seeds.json` | events (`origin=crawler`), `field_access.json`, HAR export | yes |
| analyze | spec, events | operations, fields, deps, flows | no |
| allowlist | spec, config | allowlist | no |
| plant | flows, allowlist, inventory | planted objects, binding observations (incl. tenant-requirement check) | yes |
| infer | planted objects | footprints, tags, state observations, volatile masks | yes |
| assemble + freeze (S6) | analyzer, plant and infer outputs, crawler trace, inventory | `model_vN` (oracle inputs), review queue entries | no |
| probe | `model_vN` | evidence events (each with its owner baseline), object registry | yes |
| oracle | `model_vN`, evidence, object registry | findings | no |
| report | findings | queue, exports | no |

**Run lifecycle (owned by `runner.py`):** make `run_id` → reset the target's log directory → configure component loggers → copy config snapshot and generated allowlist into the run folder → write the run record (including `isolation_mode`, hashes) → run the stages → drain the writer, record `queue_stats`, close the store. Traffic stages refuse to start without an allowlist, a configured isolation mode and a passing ready check.

**CLI:** thin (argparse, load config, call one function, map errors to exit codes). Subcommands as modules land: `build-allowlist`, `import-har`, later `analyze`, `plant`, `infer`, `freeze`, `probe`, `evaluate`. `run` chains stages with `--from` and `--to`. Every stage accepts `--target` and `--dry-run`.

**Run folder:** `runs/<target>/<run_id>/` holds `run.json`, `config.snapshot.yaml`, `allowlist.generated.json`, `artifacts/`, `exports/`; `runs/<target>/store.db` holds events and findings; `runs/<target>/logs/` holds the latest run's logs.

**Isolation modes** (recorded per run, never compared across modes unknowingly): `fresh_objects` (plant per sequence; objects are left behind), `read_only` (writes go to `needs_review`); any other value is rejected (DR11). Benchmark runs reset every configuration to the same initial state on the lab side; the tool never triggers it.

**Testing:** stages tested directly with pytest against a temp target directory; one smoke test calls `main([...])` with `--dry-run`; later an end-to-end test against the custom mock with a fixture spec and HAR.


### 11.1 Stage interface and unbuilt stages (DR43)

The orchestrator (`runner.py`) can be built before the stages. Every stage is registered in `stages.py` under one interface, `run(ctx: RunContext) -> StageResult`; a stage that is not built yet is a stub whose `run` raises `NotImplementedError`.

- Only the stages inside the requested `--from` / `--to` range are called; `run --from ingest --to analyze` ends `ok` when those stages exist, whatever is missing after them.
- A stub that is called ends the run as `aborted`; it does not crash the process. The runner catches `NotImplementedError` and pushes `stop(stage_not_implemented, stage=<name>)`; any other stage exception pushes `stop(stage_error)`. The lifecycle then still completes: drain the writer, write `run.json` with the counts so far, export. [T] owner request 2026-12-15 (readable demo export).
- The abort reason is written to `run.json` `abort {reason, stage, at, control_seq}` (`run` 1.1.0, accepted 2026-12-15, Q-55).

### 11.2 Run control: kill switch and throttle (DR43)

**One state, one owner.** The orchestrator owns a single `RunControl` state; it is the only writer. Every other module reads an immutable snapshot and pushes signals. One value replaces a separate stop flag and throttle flag that could disagree. [T] owner ruling 2026-12-15.

| Field | Values |
|---|---|
| `level` | `normal` (rate = `rate_max`) · `throttled` (rate < `rate_max`) · `stopped` (latched) |
| `rate` | current requests per second, in `[rate_min, rate_max]`; both configurable (`run_control.rate_min`, `run_control.rate_max`; `rate_max` defaults to `budgets.rate_per_second`, crawler: `crawler.budgets.rate_per_second`) (Q-59) |
| `hold_until` | timestamp or null; set from `Retry-After`; no send before it |
| `seq`, `reason`, `since` | change counter (stamped on every event), last reason, time of last change |

**Signals (push).** Modules never change the state; they push a signal and the orchestrator applies it.

| Signal | Pushed by | Trigger | Effect |
|---|---|---|---|
| `congestion` | `client` (response path) | response 429 or 504; request timeout. Latency excursion: off, TODO (Q-57) | multiplicative decrease, at most once per request sent (coalesced); a 429 step is re-sent once after the wait (rule 5) |
| `congestion` | `store` (`StoreWriter`) | queue pressure ≥ `throttle_threshold` | multiplicative decrease, coalesced to at most one per `max(1/rate, SRTT)` |
| `hold(until)` | `client` (response path) | `Retry-After` on a 429 | `hold_until = max(hold_until, until)`; above `max_retry_after_s` → `stop(retry_after_exceeds_cap)` |
| `ack` | `client` | clean response (none of the above) | input for additive increase; never raises the level by itself |
| `stop(reason)` | operator (`control` kill file or SIGINT/SIGTERM); `client` response path (502 or 503: `target_server_error`; persistent congestion: `target_unresponsive`); `store` (writer failed after retries: `writer_unhealthy`, Q-60); `egress_guard`; `runner` | see rule 1 | `level = stopped`; latched |

**Who sends target signals (DR3 kept).** Signals about the target are pushed from the response path of the safety path, that is `client` step 5 (§5.2), the only code that sees responses. `decide()` stays a pure function of the request and never pushes or reads responses. "The gateway pushes" in the owner's ruling of 2026-12-15 means this response path. [T] DR3, DR13.

Status mapping (owner ruling 2026-12-15, Q-58): **429 → throttle** (and hold on Retry-After); **504 and timeouts → throttle** (a timeout is the loss analog in TCP, [S] RFC 6298); **502 and 503 → stop**, a server-side problem ([S] RFC 9110 §15.6.3, §15.6.4). Not a signal: **500**. RFC 9110 §15.6.1 defines it as an unexpected condition in the server; for a tester it is usually caused by the probe's own input, and REST fuzzers report it as a bug, not as load ([P] RESTler, Atlidakis et al. ICSE 2019). Audit note: a 503 is usually temporary (RFC 9110 says the server "is currently unable" to handle the request, often with Retry-After), so stopping on it is the conservative choice; [A] based on the assumption that a lab target answering 503 is not in a state worth testing.

**Rules**
1. **Stop latches.** No signal and no timer leaves `stopped`. The run ends `aborted`, with the reason in `run.json` `abort` (Q-55). Stop reasons (open list): `kill_switch`, `stage_not_implemented`, `stage_error`, `egress_violation`, `target_server_error`, `target_unresponsive`, `retry_after_exceeds_cap`, `writer_unhealthy`. [T] owner rulings 2026-12-15.
2. **Down by anyone, up only by the orchestrator.** Signals can only lower the rate, add a hold, or stop. Only `RunControl` raises the rate, and only after `quiet_period_s` with no congestion signal (counted from the end of any hold).
3. **Read before every send.** `client` reads the snapshot at step 0 and again at step 4 (§5.2), right before the socket send. The stop guarantee is: no request whose send step starts after the stop is published. The single in-flight request (DR28) cannot be recalled, so stop latency is at most one request timeout.
4. **Retry-After overrides the rate, only to slow down.** The next send waits for `max(last_send + 1/rate, hold_until)`. A Retry-After never makes sending faster. Both forms (delay-seconds and HTTP-date) are parsed. [S] RFC 9110 §10.2.3; RFC 6585 §4 (429 may carry it). A 503 stops the run, so its Retry-After is only logged.
5. **A throttled step is re-sent once.** A 429 says nothing about authorization, so it is never judged. After the decrease and any hold, `client` re-sends the same step once (new `event_id`, same `action_id`; it counts toward the budget). The first attempt stays in the store and the export as evidence only: it carries `metadata.resent_as = <new event_id>`, is not judged, and is counted in `run.json` `control_summary.resent_steps`, so nothing is dropped silently. If the re-sent step also gets 429, it is judged `needs_review` with `review_reason: throttled_response`, never `safe`. A 429 on a prefix or baseline step is handled the same way; a second 429 there makes the sequence invalid as usual (`valid_request = false`). [T] owner ruling 2026-12-15. Re-sending a write rests on [A] the assumption, stated by the owner, that a server answering 429 did not process the request. RFC 6585 §4 does not guarantee it (an application-level limiter can run after the handler), and RFC 9110 §9.2.2 limits automatic retries to idempotent requests; the sequence's readback, which still runs after the re-send, is the guard: an effect from either attempt is seen there (Q-56).
6. **Persistent congestion stops the run.** `consecutive_floor_signals` congestion signals in a row while `rate = rate_min` → `stop(target_unresponsive)`.
7. **Writer failure aborts the run.** When the evidence writer fails to commit after `writer_retries` consecutive attempts (`audit_unavailable`), `store` pushes `stop(writer_unhealthy)`: no evidence is being recorded, so the run cannot continue. An exhausted request budget ends the current traffic stage, not the run. [T] owner ruling 2026-12-15 (Q-60); the retry count is [A].
8. **Every change is logged** with old and new values, source, reason and the triggering `event_id`: store table `control_events`, exported as `exports/control.jsonl` (provisional 0.x; owner ruling 2026-12-15, Q-54). Every HTTP event carries the state it ran under in `metadata.control = {level, rate, seq}` (open field; no contract change).

**AIMD.** The rate follows additive-increase / multiplicative-decrease, as in TCP congestion control. Serial execution (DR28) fixes the window at one request, so AIMD acts on the **rate**, not on a window.

| Parameter | Default | Evidence |
|---|---|---|
| start rate | `rate_max` | [A] Based on the assumption that the configured maximum rate is already a rate the tester judged safe for the lab target, so no slow start is needed. |
| decrease `beta` | 0.5 (`rate = max(rate_min, rate × beta)`) | [S] RFC 5681 §3.1 (ssthresh = FlightSize/2 on loss); [P] Jacobson, "Congestion Avoidance and Control", SIGCOMM 1988; [P] Chiu & Jain, Computer Networks and ISDN Systems 17(1), 1989 (AIMD with any 0 < beta < 1 converges to an efficient, fair operating point). Gentler alternative: 0.7 ([S] RFC 9438, CUBIC). |
| one decrease per reaction | per request sent (client); per `max(1/rate, SRTT)` (store) | [S] RFC 5681 §3.2 and RFC 6582: one reduction per loss event within a window; the window here is one request. |
| increase `alpha` | +1 request/s every `increase_interval_s` = 10 s without a congestion signal, up to `rate_max` | [S] RFC 5681 §3.1 (about one segment per RTT in congestion avoidance) gives the shape; the 1 req/s and 10 s values are [A] based on the assumption that a 10 req/s lab maximum should recover from half rate in under a minute. |
| `quiet_period_s` | 30 | [C] Kubernetes HPA uses a stabilization window (default 300 s for scale-down) against flapping; [A] based on the assumption that 30 s covers a lab target's short overload bursts. |
| `rate_min` / `rate_max` | 0.5 request/s / `budgets.rate_per_second`; both configurable (Q-59) | [A] based on the assumption that one request every 2 s is still useful progress for a demo run; the maximum is the tester's configured rate [T]. |
| `consecutive_floor_signals` | 5 | [S] RFC 1122 §4.2.3.5 sets a give-up threshold for retransmissions (R2); the value 5 is [A]. |
| `max_retry_after_s` | 300 | [A] based on the assumption that a hold longer than 5 minutes means the target is unavailable for testing. |
| `writer_retries` | 5 | [A] based on the assumption that five consecutive failed commits mean the writer is unhealthy, not briefly slow. |
| latency signal | **off (TODO, Q-57)**; design when enabled: per-operation SRTT/RTTVAR with alpha 1/8, beta 1/4, signal when a sample > SRTT + 4·RTTVAR after ≥ 5 samples | estimator: [S] RFC 6298 §2; delay as a congestion signal: [P] Brakmo & Peterson, TCP Vegas (IEEE JSAC 1995), [S] RFC 6817 (LEDBAT); threshold use is [A]. |

**Dependency direction.** `client` (L3) and `store` (L1) must push to the orchestrator (L7) without importing it. A `ControlPort` protocol (`snapshot()`, `push(signal)`) lives in `common` (L0); `RunControl` implements it and is injected through `RunContext`. [P] Martin, "The Dependency Inversion Principle", C++ Report 1996. The gateway engine takes the `stopped` flag as an argument and stays pure (DR3).

**Sketch** (structure only; not code to copy):

```python
# common/control.py  (L0)
class Level(Enum): NORMAL, THROTTLED, STOPPED
@dataclass(frozen=True)
class ControlState: level; rate; ceiling; hold_until; seq; reason; since
@dataclass(frozen=True)
class Signal: source; kind  # congestion | hold | ack | stop
              reason; until=None; event_id=None
class ControlPort(Protocol):
    def snapshot(self) -> ControlState: ...
    def push(self, sig: Signal) -> None: ...

# pipeline/run_control.py  (L7): the only writer
class RunControl(ControlPort):
    # lock around apply(); snapshot() returns the current immutable ControlState (atomic swap)
    # apply(): stopped → ignore everything; stop → latch, log, done
    #          hold → extend hold_until (cap → stop); congestion → coalesce, rate*beta, floor rule
    #          ack / timer → additive increase only after quiet_period
    # every change → store.append_control_event(old, new, signal)

# pipeline/stages.py: registry; unbuilt stage = stub raising NotImplementedError
# pipeline/runner.py: try stage.run(ctx) / except NotImplementedError → push stop(stage_not_implemented)
# control/kill_file.py: polls the kill-switch file (1 s) and on SIGINT/SIGTERM pushes stop(kill_switch)
```

Tests: stop latches against later `ack` and timers; a stop published during the write-ahead commit prevents the send; a congestion burst gives one decrease per request; a 429 is re-sent once and a second 429 gives `needs_review` (`throttled_response`), never `safe`; 502 and 503 stop the run, 504 and timeouts decrease, 500 changes nothing; Retry-After as seconds and as HTTP-date; Retry-After above the cap stops the run; five failed commits stop the run with `writer_unhealthy`; an unbuilt stage gives `aborted` with a complete export; each change appears once in `control.jsonl`.

---

## 12. Configuration reference (`config/<target>/gateway.yaml`)

```yaml
target_id: ...
target: {base_url: ...}
scope: {in_scope_hosts: [...], out_of_scope_default: block, pass_hosts: []}   # pass_hosts stays empty
undocumented_policy: null        # REQUIRED: block | hold | allow_and_flag
approved_patterns: []            # specific method + path (+ actor); no "*" wildcards in real runs
extra_methods: []                # explicit additions beyond the spec (reset, BFLA probes)
operation_overrides: {}          # keyed by operation_id or "METHOD /path"
budgets: {max_requests_per_run: 5000, rate_per_second: 10}   # execution is serial (DR28)
destructiveness: {enabled_tags: [read, create, mutate, advance],   # declared tags feed classification (not exhaustive); the gateway ignores them
                  disabled_tags: [terminal, session_affecting, unknown]}
tls: {upstream_trust: config/<target>/certs/lab-upstream.pem}
dry_run: false
classification:                  # DR21
  unknown_ops: classify          # classify | skip
  order: [read, create, mutate, advance, suspected_destructive]
  suspected_destructive_tokens: [delete, remove, destroy, terminate, reset, wipe, purge, logout, password, credential, token, role, deactivate, cancel, createdb, init, seed, populate, setup]
  no_creatable_target: skip      # /me and system-level operations, unless allowed per operation
signup_probes:                   # Q-42: F3-W at sign-up
  max_throwaway_accounts: 20     # one per F3 candidate of the sign-up operation; never used as actors
approval_scopes:                 # DR10, DR21, DR44: granted by run config, per stage; read by the send policy, not the gateway
  classify: [unknown, create, mutate, advance]
  probe: [create, mutate, advance]
isolation:                       # DR18
  egress_guard: required
  allowed_executables: []       # Q-31: filled only by the crawl stage (Playwright driver)
  mode: fresh_objects            # fresh_objects | read_only (DR11)
flows:                           # DR30
  max_prefix_depth: 8
  spec_candidate_report: false   # optional capped report of spec-only flows
  spec_candidate_cap: 500
crawler:                         # DR23, DR37
  enabled: false                 # Q-28: run the crawl stage only when true
  policy_profile: scope_only     # host and port only
  unsafe_methods: allow          # allow | block
  api_permission_discovery: false  # DR40: crawler 2xx from a rendered page → inferred allow, only for roles without an exhaustive inventory list
  seed_from_har: true            # DR38: start pages from imported HAR page loads
  seed_drop_query_params: [token, code, otp, reset, session, key]
  budgets: {max_requests_per_run: 2000, rate_per_second: 5, max_unsafe_requests: 200, max_seed_urls: 200}
  blocked_unsafe_tokens: [logout, delete, remove, destroy, reset, password, credential, token, role, deactivate, cancel]
logging: {level: INFO, max_bytes_per_file: 10485760}
run_control:                     # DR43; every value below is labelled in §11.2 (most are assumptions)
  beta: 0.5
  increase_step_rps: 1
  increase_interval_s: 10
  quiet_period_s: 30
  rate_min: 0.5
  rate_max: null                 # null = budgets.rate_per_second
  writer_retries: 5              # Q-60
  consecutive_floor_signals: 5
  max_retry_after_s: 300
  throttle_statuses: [429, 504]  # plus timeouts (Q-58)
  stop_statuses: [502, 503]      # server-side problem (Q-58); 500 is no signal
  latency_signal: false          # TODO (Q-57)
  kill_file: runs/<target>/KILL  # DR29: create the file to stop the run
store: {synchronous: NORMAL, batch_max_events: 50, batch_max_ms: 5, queue_max_events: 10000,
        queue_max_bytes: 67108864, throttle_threshold: 0.5, pause_threshold: 0.9, audit_timeout_ms: 2000}
```

---

## 13. Lab side (not part of the system)

### 13.1 RunTrace and the mitmproxy recorder
Purpose: stand in for human, browser or Burp capture on apps with no frontend. RunTrace drives valid sequences (and exploratory ones) as each actor through a mitmproxy instance that records the traffic; the result is a HAR the system ingests like any human capture.

Requirements on the recorder and RunTrace output:
1. **Clean HAR.** No custom headers on the wire, no case ids or expected outcomes in any HAR field. `x-lab-*` headers are removed from RunTrace's requests; if any remain, `ingest` rejects the file.
2. **Per-actor files.** Emit one HAR per actor (the architecture's fallback attribution) so attribution does not depend on an extension field.
3. **Faithful credentials.** The ingest actor map decodes tokens in memory, so the HAR must carry the original `Authorization`. The existing export redacts it, so the recorder needs a raw-HAR writer for lab synthetic credentials; `ingest` redacts when it stores.
4. **No enforcement needed.** The target is a local lab app; the recorder does not need allowlists, budgets or audit writes. It may keep a loopback-only guard.
5. **Location and dependencies.** Lives under `lab-apps/tools/recorder/`; `mitmproxy` moves from the system dependencies to a lab extra; `src/proxy/client.py` (RunTrace's urllib client) moves out of `src/`.

### 13.2 Sidecar and ground truth
- **Sidecar** (`sidecar.json`): per step `workflow_id, sequence_id, step_idx, intended_actor, object_refs, valid_request, expected`, keyed to HAR entries by an opaque ordinal assigned by the recorder (decision Q-7). `case_id` lives only in the ground-truth file.
- **Evaluator (`eval/`)** is the only place that joins sidecar and ground truth to events, after execution. Unjoined events and steps are reported, not dropped. Ground truth (`planted` and `benign`, `development` vs `held-out`) is never an input to the tool.

### 13.3 Evaluation outputs
Workflow, operation, role/object-pair coverage; valid-sequence rate; provenance rate; planted-case coverage; precision, recall, FPR per family; planting coverage; verdict distribution by evidence level; inferred-vs-ground-truth model comparison (measures RQ1). Events with `gateway_verdict` other than `forwarded` are excluded and reported separately. Freeze metrics, split and model before the measurement run.

---

## 14. Boundary tests

| Test | Asserts |
|---|---|
| `test_boundaries` | `src/` never imports `lab-apps/` or `eval/`; only `src/client/` imports an HTTP library |
| `test_no_labels_in_inputs` | HAR, spec, inventory and artifacts contain no `case_id`, `x-lab-*` or expected outcomes |
| `test_gateway_ignores_client_headers` | spoofed actor, approval or operation headers have no effect |
| `test_gateway_never_gates_on_destructiveness` | a documented operation is forwarded whatever its declared tag; the verdict reports the tag (DR44) |
| `test_stage_asks_send_policy` | each traffic stage calls `may_send` (or the crawler guard) before `client`; a refused operation produces no `client` call (DR44; added when the stage is built) |
| `test_no_redirect_follow` | a 3xx to an out-of-scope host is blocked at the next hop |
| `test_egress_guard_denies_direct` | a direct `requests` connection, a `curl` subprocess, and a connection to a host outside the admission all raise `EgressViolation` |
| `test_traffic_stage_requires_guard` | traffic stages refuse to start when the guard is inactive |
| `test_unknown_ops_on_sacrificial` | classification never targets seed objects or the actor's own account |
| `test_pipeline_without_reset` | the pipeline completes on a target with no reset switch |
| `test_state_restoration_rejected` | a config with a `state_restoration` key or `isolation.mode: restoration` fails validation (no reset is assumed, DR11) |
| `test_tags_not_in_allowlist` | classification leaves the allowlist hash unchanged; the send policy reads tags from the overlay |
| `test_crawler_scope_only` | the `scope_only` profile blocks a foreign host and a redirect to one, and does not apply the operation allowlist |
| `test_crawler_seeds_filtered` | `crawl_seeds.json` holds only in-scope GET page loads; HAR API calls, unsafe methods, blocked-token paths and one-time-token URLs are dropped; no HAR cookie or header reaches the crawler |
| `test_crawler_via_client` | every crawler request appears as a `client` event with `origin=crawler`; `src/capture` imports no network library; a request routed around the handler fails (host-block backstop) |
| `test_hash_before_redact` | raw-body hash equals the hash of unredacted bytes |
| `test_deterministic_analyzer` | same inputs give byte-identical artifacts |
| `test_freeze_immutable` | `model_vN` cannot change; probes never write to it; no object instances in `model_vN` |
| `test_imported_fieldaccess_ignored` | a `_fieldAccess` extension in an imported HAR never reaches `allowed_field_set` |
| `test_no_inferred_deny` | no `operation_permissions` cell with `deny` has an inferred source |
| `test_gateway_default_deny` | missing allowlist or rule → blocked |

---

## 15. Planning

### 15.1 Build order and next steps per module

| Order | Module | Next steps | Done when |
|---|---|---|---|
| 1 | `inventory` | schema, loader, sessions, optional `business_rules` (schema-validated YAML), `resolve_actor`, tests | actor map resolves tokens for the custom app |
| 2 | `ingest` (HAR) | adapter, shared stage, coverage report, lab-header rejection | recorder HAR imports with 0 rejected, all entries attributed |
| 3 | recorder + RunTrace relocation | move out of `src/`, per-actor raw HAR, strip labels, sidecar writer | clean HAR passes the no-labels test |
| 4 | `spec/analyzer` c, b, a, d | deps first, then fields, operations, flows | deterministic artifacts for the custom app |
| 5 | `client` + `egress_guard` | normalizer, admission, write-ahead, no redirects, run-control check before send, runtime guard; send policy on the planner side (§4.1) | boundary and egress tests pass; replays one workflow through it |
| 6 | sidecar join + coverage | evaluator join, unjoined reporting | first coverage report from real events |
| 7 | `model` (S6 assembly) | access policy, allowed field set, state model, mined constraints, versioning | `model_v1` frozen from recorder HAR with all three oracle inputs populated |
| 8 | `planting`, `inference`, `probes`, `oracle` | per `workflow.md`; classification on sacrificial objects (§10.1); evidence levels (§10.2); start with role-matrix and BOLA probes | F1 and F2 detected on planted cases with replay |
| 9 | `pipeline` | grow runner as stages land | `run --from ingest --to oracle` on the custom app |

### 15.2 Schedule risk (fallback only)
Owner ruling 2026-12-13: delivery is best effort on the full pipeline; the cut line below applies only if the schedule slips.

Phase 1 ends with the roadmap's W14–W15 freeze (12/2026–01/2027), and the Phase 1 deliverables include the safety gateway, replay harness and the four baselines (manual/Burp, role-matrix regression, random mutation, schema-based negative testing). The baselines need `client` plus simple deterministic probe generators, so `client` is on the critical path ahead of `model`. Proposed cut line: **minimum** = `inventory`, `ingest`, analyzer a to c, `client`, role-matrix and negative-test generators, evaluator join and coverage; **stretch** = `model` freeze and `planting`; **Phase 2 / later** = `inference`, full `probes` and `oracle`. This follows the Phase 1 boundary in `research_questions.md`, which excludes the AI planner and the quantitative HITL study.

### 15.3 Milestone alignment
M3 Replay/Evidence MVP (11/2026) maps to steps 2, 3, 5; M4 Phase 1 acceptance (01/2027) maps to steps 1 to 6 plus the baselines.