# Architecture In-Depth: Module Details and Planning (v0.18)

Companion to `Architecture.md` (current design, kept clean), `decisions.md` (decisions, problems, open questions, rationale) and `workflow.md` (stage semantics, oracle rules). This file holds module internals, contracts and planning. Tags and status values are the same as in part 1. `docs/Taxonomy/families.yaml` is frozen and is the base every contract here must satisfy (DR32). Evidence labels [P] paper, [S] specification, [C] case, [A] assumption, [T] team decision are defined in `workflow.md`.

Contents: 1 common · 2 store · 3 spec loader and allowlist · 4 gateway engine (4.1 send policy) · 5 normalizer, client, egress guard and session (5.5) · 6 inventory · 7 ingest · 8 analyzer · 9 model (oracle inputs) · 10 testing core (10.0 shared rules, send policy, request synthesis `synth`, 10.1 planting S4, 10.2 inference S5: classification, volatility, HAR trust levels, 10.3 probes S7: templates, owner baseline, object registry, 10.4 oracle S8: evidence levels, secondary findings, finding producers, 10.5 crawler, 10.6 later modules) · 11 pipeline (11.1 stage interface, 11.2 run control: kill switch and throttle, 11.3 entry point) · 12 config · 13 lab side · 14 boundary tests · 15 planning

---

## 1. `common` (L0) [CORE]

| File | Content | Note |
|---|---|---|
| `types.py` | `GatewayRequest`, `VerdictRecord` | frozen dataclasses |
| `hashing.py` | `sha256_hex`, canonical fingerprint, response hash | raw-body hash before redaction |
| `redaction.py` | `redact_payload`, `redact_log_text` | credential keys, JWTs, cookies, body labels |
| `ids.py` | event/run id generation | caller assigns `event_id` (idempotent append) |
| `config.py` | load and validate the configuration file (§12) | `undocumented_policy` required; fails closed |
| `logging.py` | per-target, per-component rotating logs, redaction filter | most recent run only |

Rules: dependency-free; the only package every other module may import. Logs are for debugging; evidence is the `events` table.
Planning: verify `redact_payload` against the test suite and add the hash-before-redact test before any capture.

---

## 2. `store` (L1) [CORE]

Separate database file from the target's. Append-only events; WAL mode; all SQL inside `Store`; no generic `query(sql)`.

**Tables:** `schema_version`, `runs` (isolation_mode, allowlist/config hashes, seed_id, queue_stats), `actor_sessions` (labels only, never tokens), `events` (request side), `event_responses` (response side, merged by the adapter), `model_versions` (immutable), `findings` (typed: one column per top-level `finding` 1.x field, `target`, `expectation`, `evidence_common` and `evidence_family` as JSON; Q-97), `finding_evidence` (`finding_id`, `event_id`, `role`: the events a finding cites, e.g. baseline, attack, readback; Q-97).

**Event fields:** run/workflow/sequence/step ids, ts, origin (`system | crawler | import`; `runtrace` imports arrive as `import`), actor, operation_id, method/host/path/query, gateway_verdict/reason/rule_id, valid_request, redacted request/response, `raw_body_hash`, `request_fingerprint`, `response_hash`, `normalized_hash` + `normalization_version`, before/after state hashes, case_id (import only, see §13), tag, undocumented, source_file, metadata.

**Store rules**
1. Callers assign `event_id`; append is idempotent on it.
2. Events and model versions are append-only; `put_model` raises on an existing version.
3. The store receives only redacted events; hash-before-redact is enforced in the normalizer and `client`.
4. Timestamps ISO UTC; bodies size-capped; parameterized SQL only.
5. Events return in insertion order within a run.

**`StoreWriter`** (durable write path used by `client`)
- Write-ahead: the request-side event is committed **before** the request is sent; if it cannot be committed within `audit_timeout_ms`, `client` does not send the request (`audit_unavailable`; the audit is a `client` step, not a gateway check, §5.2). The response side is committed before the caller receives the response.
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

**Allowlist builder.** Spec operations + the scope keys of the configuration file (§12) → `allowlist.generated.json`. The allowlist says only which requests are in scope: entries (`operation_id`, method, route template, `source`: `spec` or `extra_methods`), `excluded_operations`, in-scope hosts as host:port, `undocumented_policy`, and `allowlist_hash`. Generated per run, versioned, never hand-edited, copied into the run folder.

Rules: OpenAPI presence documents an operation; it never authorizes a write. Nothing about whether an operation should be sent is in the allowlist: no destructiveness, tags, approvals, rates or caps (§10.0). Learned tags live in `tags.json` (DR21). `excluded_operations` is the tester's way to keep an operation from ever being sent; keys are `operation_id` or `"METHOD /path"`. [T] DR44; owner rulings 2026-12-16 ("the gateway only keeps the requests in scope, nothing else"; declared destructiveness and approved patterns deleted).

---

## 4. `gateway` engine (L3) [CORE]

`decide(request, *, allowlist, profile="strict") -> Verdict` is a pure function with no network code. It answers one question: **is this request in scope?** In scope means the host and port are in scope and, under the `strict` profile, the method and path match an allowlist operation (or, for an undocumented request, the `undocumented_policy` admits it). Order of checks: unknown profile → block; missing allowlist (`strict`) → block; non-canonical path → block; host and port not in scope → block; under `scope_only` stop here and forward; method + path match an entry (then `extra_methods`) and the operation is not in `excluded_operations` → forward; otherwise apply `undocumented_policy`. Nothing else. [T] DR3, DR44; owner ruling 2026-12-16.

**Not in the gateway** (each has one owner elsewhere):

| Concern | Owner |
|---|---|
| whether an operation may be sent (learned and producer tags, per-stage rule) | the stage's send policy before `client` is called (§10.0); crawler: `capture/unsafe_guard.py` (DR37) |
| kill switch and send rate | run control (§11.2), read by `client` before every send (§5.2 steps 0 and 4) |
| write-ahead audit | `client` (§5.2 step 3) |
| dry-run | `client` (§5.2 step 2b) |
| request cap (`budgets.max_requests_per_run`, `null` = uncapped; crawler caps) | `client`, counted per run (Q-67) |

**Rules**
- **Direction.** Every outbound request is checked. Inbound responses are passed (size/time caps, decompression limits, redaction still apply in `client`; content is untrusted data). Human capture in external tools is outside the gateway.
- **Redirects.** A 3xx is passed, but each next hop is a new outbound request and re-enters `decide()`. No client follows redirects by itself.
- **Blocked requests.** Out of scope → never sent; caller gets an immediate gateway-marked response (`X-Gateway-Verdict: blocked`); event stored with verdict and reason; counted separately; not safety violations. The safety KPI counts requests that reached the upstream out of scope.
- **Undocumented paths.** `undocumented_policy`: `block` | `allow_and_flag`. No default. (`hold` with approved patterns was deleted, owner ruling 2026-12-16; DR6.)
- **Verdict metadata.** A forwarded verdict carries the matched `operation_id` and `route_template`, so `client` can fill the event. Nothing else.
- **No other input.** The gateway reads neither `tags.json`, nor the non-scope keys of the configuration file, nor any header that claims approval or identity (DR15, DR44).
- **Policy profiles.** `strict` (default): host and port plus the operation allowlist. `scope_only` (crawler, DR23): host and port only; no path or operation allowlist (pages and assets are not API operations). Redirect re-check applies to both.
- **Out of reach.** Requests the target makes on its own (SSRF, webhooks) never pass the gateway; control by lab network isolation (Docker network, OPNsense) and record it in the threat model.

Planning: the engine is fail-closed (missing allowlist, non-canonical path, out-of-scope host, undocumented operation); keep those tests as regressions. Code follow-up (PR-27): done 2026-12-16 for `decide()` (no `config` argument; kill switch, dry run and `allow: false` removed; `excluded_operations` added), allowlist entries (no `destructiveness`, `tags`, `allow`) and config validation (deleted keys rejected). Still open: move `budgets.py`, `kill_switch.py` and `audit.py` from `src/gateway/` to `src/client/`.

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
   if the snapshot is `stopped`, return without sending (the stage ends; nothing was attempted);
1. normalize → `decide()` (scope only, §4);
2. on `forwarded`, the gateway returns an admission token;
2b. if `dry_run`, commit the event with `gateway_verdict = dry_run` and return without sending (the frozen field keeps its name; the value is set by `client`, not by `decide()`);
3. write-ahead commit of the request-side event;
4. re-read the snapshot; if `stopped`, do not send (the step is committed with `response_complete = false` and `metadata.not_sent_reason = kill_switch`); else send; the send function accepts only a request carrying an admission token;
5. commit the response side; classify the response and push a signal if it is one (§11.2); then return the response.

Rules: at most one request in flight (serial execution, DR28); a `profile` argument selects `strict` (default) or `scope_only` (crawler only, DR23); no automatic redirects; assert the prepared URL equals the canonical URL (some libraries re-encode); a boundary test fails if any module outside `src/client/` imports `requests`, `httpx` or `urllib`; actor, run, sequence and step identity are attached by the caller's run context, never taken from request headers; `client` does not decide whether an operation may be sent (the caller has already asked the send policy, §10.0).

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

### 5.5 Session (`src/session/`, DR47)
Purpose: turn an inventory session (a literal `password` or `token`, or a credential reference; DR51) into a live session, attach it to requests, keep it alive, and prove which identity it carries. Authentication is used, never tested ([T] `families.yaml` D2).
- **Acquire.** `acquire(actor, session) -> Credential` (memory only, never stored or logged; `actor_sessions` holds labels only). From the inventory `auth` block (§6; next to the sessions it serves, Q-78): the login `operation_id`, a body template whose `{secret}` is the session's `password` (or the value its `env:`/`dotenv:` reference resolves to) and whose `{identifier.<claim>}` comes from the actor's identifiers, where the token is in the response (JSON path, or `Set-Cookie`), and the injection scheme (from OpenAPI `securitySchemes` unless `auth.inject` overrides it). A session with a `token` is injected as is (no login, so an expired token makes the actor `actor_unavailable`); `password` and `credential: login_flow` log in with the `auth` block. Every secret is masked by value in every redaction call (`common/redaction.py`), so a password echoed in a response body is not stored either.
- **Send rule.** Auth requests go through `client` like every request, under the fixed send set `auth` = {login operation, refresh operation} (§10.0); logout, password reset and wrong-credential attempts are never sent (workflow §9).
- **Inject.** `inject(request, credential)` adds the header or cookie before `client` normalizes the request; identity is attached by the caller's run context, never read back from headers (§5.2).
- **Refresh.** Proactively before the token's `exp` (JWT) or every `auth.refresh_interval_s`. After **any 401** to an actor believed live, run liveness: if it fails, re-acquire once and give the 401 step no verdict (`actor_unavailable`, contracts §7.1); if it passes, the 401 is a normal deny (and the evidence `wrong_401` needs, DR22). A second failed acquire retires the actor for the stage.
- **Liveness and identity.** `liveness(actor)`: the identity read (Q-73, sent under Q-77) as that actor; ok when it answers 2xx and carries the actor's identifier and, where known, the frozen role and tenant. Also the post-probe check for `identity_risk` attacks (§10.3 step 7).
- **Ready check** (traffic stages, §11): egress guard active, allowlist present, liveness per actor. A failing actor is `actor_unavailable`; with no live non-anonymous actor the stage ends `ok` with every work item `actor_unavailable` (no new abort reason).
- Evidence: [C] EvoMaster `auth.md` (declarative login endpoint and token extraction); [C] RESTler `Authentication.md` (token acquisition plus mandatory `token_refresh_interval`); [S] OpenAPI 3.x `securitySchemes`; [S] RFC 6750 §3.1 (`invalid_token` for an expired token). [A] based on the assumption that the identity read is not itself denied to a live session.
- Tests: tokens never reach the store, logs or exports; an expired token gives `actor_unavailable`, not `safe`; a 401 with passing liveness is judged as a deny; logout is never sent; the ready check blocks a stage with the guard inactive.

Planning (§5): next module after `ingest` and the analyzer start; it is on the critical path for the Phase 1 baselines (§15).

---

## 6. `inventory` (L2) [CORE, next]

**In:** `config/<target>/inventory.yaml`.

```yaml
hosts: [{base_url: ...}]      # HAR attribution and the login base URL; NOT scope (scope is config only, INVENTORY.md §5)
actors:
  - label: alice
    role: customer            # optional, may be unknown
    tenant: tenant_a          # optional
    identifiers: [alice@lab, u-101]                     # for HAR attribution
    sessions:                 # sessions available for this actor (several allowed)
      - {session_id: alice-1, password: Lab-Alice-1}      # lab only (DR51); logs in with `auth` below (§5.5)
      - {session_id: alice-2, token: <lab token>}         # injected as is, no login
      - {session_id: alice-3, credential: env:ALICE_PW_3} # reference; same as password, value from env
  - label: anonymous
seed_objects: []              # optional, declared only
auth:                         # optional; required when a session has a password or credential: login_flow (§5.5, Q-78)
  login_operation: login        # operation_id or "METHOD /path"
  body: {username: "{identifier.username}", password: "{secret}"}   # placeholders only, never values
  token_from: $.auth_token      # JSON path in the response, or "set-cookie:<name>"
  inject: null                  # null = from OpenAPI securitySchemes; or bearer | cookie:<name> | header:<name>
  refresh_operation: null       # optional; else re-login
  refresh_interval_s: null      # null = from the token exp when it is a JWT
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

**Invariants:** secrets only in a session's `password` or `token` (lab targets, DR51) or as `env:`/`dotenv:` references resolved at use time; literal values registered for redaction on load and never stored, logged, exported or hashed (`inventory_hash` is over `redacted_view()`); a model sees only the redacted view; an `anonymous` actor always exists (D2); the system runs with the optional section absent.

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
| e. Resource map | `resources.json` | per resource **type** (collection path segment merged with the schema the operations return); per operation its `kind` (`create`, `item_read`, `item_write`, `item_delete`, `collection_read`, `action`), target type and **`object_ref`** `{name, in: path|query|body|header, pointer, basis}` (Q-102): a route ending in a parameter gives `in: path`; otherwise the single required input named in the inventory `id_params`, else the single required id-named input fed by an id leaf in `deps.json`, else the single required id-named input, and the kind follows the method (e.g. [C] crAPI `get_report_byID` `?report_id=` → `item_read`, `return_order?order_id=` → `action`); several or no candidates → `unmapped_object_refs`; `target_inputs` lists the id-named or `deps.json`-fed query and header parameters (Q-77); `item_param` stays as the alias of a path `object_ref`; the **snapshot pair** per type (item GET + collection GET on the same collection path); the **identity read** if detected (authenticated GET, no path parameter, response carries the caller's identifier); unmapped operations listed, never guessed. Inventory `resources` entries (INVENTORY.md §4.1) take precedence over inferred mappings for the operations they name; every mapping records `source: inventory | spec | har` (Q-72 amended 2026-12-18). S4 and S5 add runtime facts to `resource_feedback.jsonl`, never to this file; S6 merges both (Q-72, DR46) |
| f. Object traces | `traces.json` | one trace per (object id, session) from imported HAR: the object id is followed through `deps.json` id flow; each call carries the state-variable values last seen for that object before it (from the latest response that carried them); calls whose before-state was never seen are kept but marked `pre_state: unknown` and excluded from `allowed_from` mining. Input to S6 F5 mining (Q-89). [P] Synoptic FSE 2011 (per-execution traces); [P] BLOCK ACSAC 2011 (per-session request/response traces) |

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
- **When:** only in the build phase (HAR analysis in S2, runtime feedback in S4 and S5). The graph is frozen at S6; probes never update it. The resource map follows the same rule: S2 writes `resources.json`, S4 and S5 append `resource_feedback.jsonl` (snapshot pair confirmed; an action's affected type from its footprint), S6 merges (Q-72).
- **Audit:** refuted edges stay in `deps.json` with a reason and are retested in the next run. The report lists pruned edges and the flows lost, because over-pruning causes false negatives.

Tests: recursive schema stays finite; cycles handled; identical inputs give identical bytes; HAR edge beats a name-match edge; prefix chains are deterministic; observed flows are deduplicated.

Planning: stage a is mostly the loader plus a classifier; start with c (highest dependency on `ingest`), then b, then d.

---

## 9. `model` (L4): oracle inputs, assembled at S6 [CORE]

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

**Inputs.** `operations.json`, `fields.json`, `deps.json` (with `dep_feedback.jsonl` applied), `flows.json`, `resources.json` + `resource_feedback.jsonl`, `traces.json` (§8 f); S4 `planted.jsonl`, `tenant_checks.json`, create runtime feedback; S5 `tags.json`, `volatile_masks.json`, `projections.jsonl`, `state_observations.jsonl`, footprints with their collection snapshots; crawler `field_access.json` and crawler events (if any); the inventory; the actors' identity reads.

**Sections.**

| Section | Built from | Rule | Required by |
|---|---|---|---|
| `actors` | inventory, identity read | labels, session ids (never secrets), role, tenant, each with its source: inventory first, else the identity read (`inferred_runtime`; a role string, or `admin` / `non_admin` from a boolean flag). **Actor context** = (role, tenant); the actor label when no role is known (Q-73) | all |
| `resources` | `resources.json`, `resource_feedback.jsonl`, inventory `resources` | types, operation kinds and target types, snapshot pairs, identity read; inventory entries win (Q-72) | S7, S8 |
| `access_policy.operation_permissions` | inventory `role_operations`, OpenAPI `security`, HAR, S4/S5 successes, crawler (DR40) | (actor context, operation) → `allow / deny / unknown`; deny only from inventory (exhaustive) or OpenAPI `security` for anonymous; inferred cells are allow-only and need ≥ 2 sessions in the context | `differential_authorization`; D7 |
| `access_policy.object_bindings` | inventory `object_bindings`, S4 binding observations, S4 tenant checks, S5 projections | per type: `user`, `tenant` flags, `unknown`; tenant rule (DR33); `public_projection` per (type, list operation) (DR39); label-fallback default = weak `user` binding (Q-74) | F1, F4 |
| `access_policy.ownership_rules` | as above, plus list snapshots | per type: owner field, tenant field or path parameter, and **tier**: **strong** = the owner field equals the creator on every planted object, *or* the list is scoped to its creator (Q-87, below); **weak** = otherwise, with `visible_to` = the actor contexts whose lists showed the object. `medium` is never emitted (kept in the frozen enum) | F1, F4 |
| `access_policy.safe_status_overrides` | inventory only | per operation | D3 |
| `allowed_field_set` | inventory `field_policy`, crawler trace, OpenAPI | (operation, actor context, R/W) → field set + `allowed_field_source`; D8 order; frozen sensitive-pattern list | `property_policy_diff` |
| `state_model` | inventory `state_rules`, `traces.json`, S5 state observations | state variables (workflow §5.3.1), edges, declared rules, mined constraints with support and status (Q-89, below) | `state_invariant` |
| `conflicts` | all builders | declared vs inferred disagreements; the declared value is used | review queue |
| `normalization_version`, `tags_hash`, `allowlist_hash`, `hints_hash`, `inventory_hash` | run | reproducibility | all |

**Scoped list ⇒ strong tier** (Q-87, owner ruling 2026-12-18: an object that other actors cannot see in their lists is owner-bound, whether by design or for lack of a role or tenant check). Strong only when all three hold, so that pagination, default sorting or a filter is not mistaken for scoping: (a) the creator's collection GET lists the object; (b) the same collection GET as ≥ 2 other sessions does not; (c) each of those lists does contain that actor's own planted objects of the type. Any guard missing → weak. Support ≥ 2 objects. [P] Atlidakis et al. ICST 2020; [A] based on the assumption that a list which shows each actor its own objects and not the others' is scoped by owner.

**Mined state constraints** (Q-89). Candidates are mined Synoptic-style from `traces.json` (one trace per object id and session, §8 f): `allowed_from`, `precedes`, `single_use`, `final`, with support ≥ 2 objects and ≥ 2 sessions and no counterexample **in the HAR**. S5 confirms them: each state-changing write runs on two sacrificial objects from two sessions (§10.2 step 3). An S5 edge that agrees adds support; an S5 edge that **contradicts** a HAR-mined constraint does **not** delete it (the app may be accepting an invalid transition): the constraint stays `mined`, its review entry carries `runtime_counterexample` (event ids), and the tester rules it a vulnerability or a wrong rule. HAR alone never makes a transition valid (principle 8). Declared `state_rules` override both. [P] Synoptic FSE 2011 (counterexample semantics deliberately softened); [P] Xu & Stoller 2014; [T] DR35, principle 2.

**No object instances.** Instance facts (creator, tenant, state, producing event) live in the run-scoped object registry (§10.3), evidence, not model. An object created inside a probe sequence is strong by construction. [T] principle 3, DR21.

**Review queue entries** written at S6: every inferred binding, projection and ownership tier, every mined constraint (with `runtime_counterexample` when present), every conflict. How accepted entries reach a later model (write-back, lineage, re-judging) is pending until the full pipeline is built (Q-92); in Phase 1 the queue is a report the tester reads, and confirmed rules are added to the inventory by hand.

**Storage and freeze** (Q-91). `freeze` writes `artifacts/model/model_v1.json` (canonical JSON, sorted keys) in the run folder and a row `(run_id, version, sha256, reason)` in `model_versions`; N counts within the run and starts at 1. `model_vN` is immutable; the oracle reads only a frozen snapshot and refuses an event whose `model_version` differs (§10.4). Provisional 0.x (contracts §8).

**Outputs.** `artifacts/model/model_v1.json`, `review_queue.json` entries, `model_report.json` (elements per section × source × status; conflicts; types per tier; constraints mined, confirmed, with counterexamples).

**Failure handling.**

| Case | Behaviour |
|---|---|
| a required input artifact is missing (stage did not run) | the sections that need it stay empty (`unknown` everywhere); recorded in `model_report.json`; S7 lint then marks the affected probes `expectation_missing` |
| contradictory inventory entries | config/inventory validation already fails closed before the run; S6 never sees them |
| a version already exists | `freeze` raises (`stage_error`) |

**Tests.** Duplicate version raises; weak evidence never becomes strong; a list missing the other actor's own objects never makes a type strong (Q-87 guard c); no `medium` tier and no `probed` status emitted; probes cannot write a frozen model; inferred permission cells are never `deny`; a type with an observed tenant-less instance is never tenant-bound; a returned field outside the type's public projection is never implicitly allowed; `field_policy` outranks crawler and OpenAPI; inventory beats every inferred value and the conflict is listed (Q-90); a declared `state_rules` entry overrides a mined constraint; an S5 counterexample keeps the constraint and attaches `runtime_counterexample` (Q-89); no instance data in `model_vN`; a label-fallback default binding never yields `violation` (Q-74); `resources.json` bytes do not change after S5 (Q-72); identical inputs give byte-identical `model_v1.json`.

**Build order.** (1) element record, `freeze` and storage; (2) `actors`, `resources`, `operation_permissions` (enough for F2 and D7); (3) `object_bindings` and `ownership_rules` with the Q-87 guards (F1); (4) `allowed_field_set` (F3); (5) `state_model` with mining and S5 confirmation (F5); (6) review entries and the report.

---

## 10. Testing core: `planting`, `inference`, `probes`, `oracle` (S4, S5, S7, S8) [CORE]

These four modules are the mechanism the rest of the system exists to serve: S4 and S5 produce the observations S6 freezes, S7 produces the evidence, S8 turns it into Findings. `workflow.md` §4–§8 defines **what** each one decides (semantics, thresholds, verdict tables); this section defines **how** each is built: interfaces, inputs and outputs per contract, internal records, failure handling, tests and build order. Where this section and `workflow.md` disagree, `workflow.md` is the semantics and this section is the bug; where this section needed a choice that `workflow.md` does not make, the choice is labelled and listed as a question in `decisions.md` (Q-61 to Q-69; Q-63 and Q-64 ruled 2026-12-16).

Contents: 10.0 shared rules · 10.1 `planting` (S4) · 10.2 `inference` (S5) · 10.3 `probes` (S7) · 10.4 `oracle` (S8) · 10.5 crawler · 10.6 later modules (`control`, `capture`)

### 10.0 Shared rules for the four modules

| Rule | Applies to | Evidence |
|---|---|---|
| One stage entry, `run(ctx) -> StageResult`, registered in `pipeline/stages.py`; the stage function only wires inputs, calls the module and writes outputs. Module logic is plain functions and classes testable without a run | all four | [T] DR43, §11.1 |
| Inputs are read from the store and the run folder; outputs are written there. No module imports another stage's module to call it (S8 never calls `probes`) | all four | [T] Architecture §3 |
| Every request goes `send_policy.may_send()` → `client` (send policy below, §5.2). The stage name passed to `may_send` selects the stage's fixed rule | S4, S5, S7 | [T] DR44 |
| A refused request is not an error: it is counted in the stage metrics by reason (`skipped_by_config`, `refused_by_send_policy`) and the work item is reported, never silently dropped | S4, S5, S7 | [T] D6 spirit; DR21 |
| Deterministic: work items are sorted by (resource type, operation_id, actor, session) before any request; ids are derived from run id and counters, never from time or randomness. Same inputs and same target responses give the same sequence of requests | all four | [T] principle 7, invariant 12 |
| Before the first request of a stage and after any `session_affecting` effect, a liveness check per actor (`session.liveness`, §5.5: identity read answers and carries the actor's identity); failure marks the actor `actor_unavailable` for the rest of the stage | S4, S5, S7 | [T] `workflow.md` §9; DR47 |
| When the request cap is reached (`budgets.max_requests_per_run`; `null` = uncapped, Q-67), the current traffic stage ends with `status=ok` and `metrics.budget_exhausted=true`, not the run; a `stop` from run control ends the stage at the next send | S4, S5, S7 | [T] Q-60, Q-67, §11.2 rule 3 |
| Request synthesis lives in a shared library `src/synth/` (L5; a library, not a stage): `fill_body`, `fill_params`, `nonexistent_id(type, sample_ids)` (observed id format, deterministic from the run id: integers far above the largest observed id, UUIDs as a v4-shaped hash of the run id, strings `r<run>-ghost-<n>`). Used by S4 (creates), S5 (writes on sacrificial objects) and S7 (baselines, attacks, the `nonexistent_id` step) | S4, S5, S7 | [T] Q-75; [P] RESTler ICSE 2019 (values from schema and dictionary); [A] an id in the observed format never created in the run does not exist |
| Run-scoped names: created objects carry `r<run_short>-<actor>-<n>` in a free-text field where the schema has one, so leftovers are identifiable without a reset | S4, S5, S7 | [T] DR11 (tool-created data tagged) |
| Build-phase events (S4, S5) set `origin=system`, `sequence_id = b-<stage>-<n>`, `step_idx`, `step_role = null`, `probe_template = null`; they are never judged (contracts §7.1 requires `step_role = attack`) | S4, S5 | [T] contracts §5, §7.1; wording clarification proposed in Q-66 |

#### Send policy (planner side, DR44)

Whether an operation may be sent is decided by the stage that plans it, before it calls `client`. `src/inference/send_policy.py` holds the two functions every traffic stage uses:
- `effective_destructiveness(learned, producer)`: learned in `tags.json` (classification, §10.2), else `create` for an operation the analyzer identifies as the producer of a resource (`deps.json`, §10.1), else `unknown`; if the two disagree the more restrictive wins and the conflict is reported (Q-19). There is no declared tag any more (owner ruling 2026-12-16). Events record the allowlist hash and the tags hash they ran under.
- `may_send(method, tag, stage)`: a safe method (GET, HEAD, OPTIONS) on a `read` operation is always sent; any other operation is sent only if its effective tag is in the stage's **fixed** set, a constant in `send_policy.py` (no longer configuration; Q-71, 2026-12-16): `plant` {create}; `classify` {unknown, create, mutate, advance}, always on a sacrificial object (§10.2); `probe` {create, mutate, advance, terminal_planted}, with `terminal_planted` only on an object the registry shows was created in the **same sequence** (Q-83); `auth` {the configured login and refresh operations only, §5.5, DR47}. `terminal`, `session_affecting` and `unknown` are never sent by probes.
- **GETs without an object target** (collections, the identity read; Q-77 as amended in v0.41): no path parameter, no `object_ref` and no `target_inputs` (§8 e); a GET whose id travels in the query, header or body has an object target, stays `unknown` and, until request filling places off-path ids, is not sent and is reported in `infer_report.skipped` as `object_ref_not_fillable`. A no-target GET has effective tag `read`, so sendable by every stage from the first one on, unless (a) the operation is in `excluded_operations` (never in scope, §3), or (b) its path or `operation_id` matches `classification.suspected_destructive_tokens` and it is not listed in `classification.safe_gets` (§12); then it stays `unknown` and is not sent. S5 verifies each sendable one once (§10.2 step 1b); a learned tag then replaces `read`. GETs with an object target keep the S5 GET-first rule. Evidence: [S] RFC 9110 §9.2.1 (safe by intent, not guarantee); [C] VAmPI `GET /createdb` (caught by rule b); [A] based on the assumption that destructive no-target GETs are named after what they do.
- Crawler requests use `src/capture/unsafe_guard.py` instead: write budget, destructive-token block and `crawler.unsafe_methods` for methods other than GET, HEAD and OPTIONS (DR37).

The gateway never checks any of this (§4), so each traffic stage gets a test that it calls the send policy (or the crawler guard) before `client` (§14).

Artifacts are internal 0.x (contracts §8). Names below are proposals; the `artifacts/` folder of the run holds them.

---

### 10.1 `planting` (S4) [CORE]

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
1. `select_targets` (sorted by resource). A HAR GET or a system-level operation (`createdb`-like, §10.2 "No creatable target") is never a plant target.
2. For each target, for each actor with a non-anonymous session, for up to two sessions per actor: run the chain's producers (each a `prefix` request in the build sequence), then the create. Goal per type: ≥ 2 objects from ≥ 2 sessions per actor (`workflow.md` S4 outputs table), so that S6's support threshold can be met. [T] workflow S4; [A] two sessions per actor are enough, based on the assumption that the threshold (≥ 2 objects, ≥ 2 sessions) is the binding constraint.
3. **Runtime feedback** (per request): 2xx → success; 400/409 → unmet precondition: requeue once after the other targets (another type may create the missing precondition), refill the body once (e.g. unique-title retry, VAmPI); 401/403/404 → access-boundary note for S6 (`create_denied`), no retry; 5xx other than 502/503 → counted as a failed attempt (500 is no run-control signal, §11.2); 429 → handled by `client` (re-send once). Two failed attempts with satisfied preconditions → `unplanted`. [T] workflow S4 step 2; the two-attempt limit mirrors the dependency-refutation rule [T] DR19 ("two independent attempts").
4. **Readback and binding observation** after each 2xx: the creator's own GET of the object and the collection endpoint as the creator. **Planted** means the readback finds the new id (item GET 2xx, or the collection lists it). A 2xx whose object is not found, and any create of a type with neither an item GET nor a collection GET, is `unplanted` with reason `not_observable`: nothing can be judged on an object whose existence and state cannot be read (Q-85). Record `BindingObservation` (below). Owner-field rule: a field whose value equals one of the creator's inventory `identifiers`, or equals the creator's value on every object of that creator and differs between creators; candidates first from `fields.json` `ownership_bearing`. [A] based on the assumption that an owner field carries an identifier the inventory lists or a value constant per creator; [C] VAmPI `owner: "alice"` (workflow S4 example).
5. **Tenant-requirement check** once per type (workflow S4 step 4), as an **authenticated** actor without a tenant. An anonymous deny on a secured operation is explained by authentication and is not recorded as tenant evidence (Q-62, accepted 2026-12-16).
6. **Dependency feedback**: every producer value that a consumer accepted, with a readback showing the same object, is appended to `dep_feedback.jsonl` as a `confirmed` observation; two failures with satisfied preconditions as a `refuted` candidate. S6 applies them to the frozen graph (§8 "When: only in the build phase"). Within S4 the planner keeps an in-memory overlay so later targets benefit. [T] DR19, DR27. Snapshot pairs confirmed by the readback (the item GET returns the created id, the collection lists it) go to `resource_feedback.jsonl` (Q-72).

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

**Outputs** (run folder `artifacts/plant/`): `planted.jsonl` (one `BindingObservation` per object), `recipes.json` (`CreateRecipe` per type, read by S5 for sacrificial objects and by S7 for fresh objects), `tenant_checks.json`, `unplanted.json`, `dep_feedback.jsonl`, `resource_feedback.jsonl`, `plant_report.json` (counts per type and reason). Events in the store as above (§10.0).

**Send policy and scope** (Q-61, owner ruling 2026-12-16). An operation the analyzer identifies as the producer of a resource (`deps.json`: its response yields the id a consumer uses) has the effective tag `create`; that is what being a producer means, so S4 can send it before S5 has classified anything. S5 later confirms or overrides it from the footprint; the more restrictive tag wins (Q-19). The plant stage's fixed send rule is {create} (§10.0). The gateway plays no part in this: it only checks that the request is in scope (§4). Evidence: [P] RESTler ICSE 2019 (A1) executes the producers it infers from the spec, with no prior tagging. Residual risk: a producer can also have a side effect beyond creating its object (e.g. a `POST` that resets state and returns an id); [A] based on the assumption that S4's surprise check (failure table below) and S5's footprint catch it after one occurrence on a disposable target.

**Failure handling.**

| Case | Behaviour |
|---|---|
| no creatable type at all (read-only API) | stage ends `ok`; the report recommends `isolation.mode: read_only` for the next run; S4 never changes the configured mode (Q-86) |
| every create of a type fails | type `unplanted`; S5 skips writes on that type; S6 leaves its bindings `unknown` |
| actor liveness fails | that actor's targets `actor_unavailable`; other actors continue |
| a create changes something outside its own object (collection shows another object changed or vanished) | stop planting that type; mark `terminal` suspicion in `plant_report` for S5 to confirm; liveness check | 
| stop signal / budget | as §10.0 |

**Tests.** Plants only operations in `select_targets` (a HAR GET is never replayed); `auth` operations never planted; ≥ 2 sessions per actor when the inventory has them; 400 → one requeue then `unplanted`; 401/403 → no retry, recorded `create_denied`; owner field found on VAmPI-shaped fixture; owner value stored only as keyed hash; tenant check ignores an anonymous 401 on a secured create (Q-62); `dep_feedback` written for a consumer that accepted a producer id; asks `may_send` before every `client` call (`test_stage_asks_send_policy`); deterministic request order on identical inputs.

**Build order.** (1) `select_targets` + `fill_body` against fixture analyzer artifacts (no traffic); (2) `plant` through a fake `client`; (3) binding observation and recipes; (4) tenant check; (5) dep feedback. Done when the custom app and a VAmPI fixture produce `recipes.json` and `planted.jsonl` matching the workflow S4 example.

---

### 10.2 `inference`: effect classification (S5) [CORE]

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
1b. **GETs without an object target** (Q-77): each sendable one (§10.0) runs once as an actor with a session, between collection snapshots of every planted type; any change tags it by effect (stop on surprise as in step 3); no change confirms `read`.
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
| in `excluded_operations` | never run (not in scope, §3); stays `unknown` | [T] owner ruling 2026-12-16 |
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

**No creatable target** (v0.10 §10.1 step 5): a **write** with no object it could run on is skipped and reported `skipped_by_config` (Q-18). GETs without an object target follow step 1b and §10.0 (Q-77): `/me` is sent as the identity read; [C] VAmPI's unauthenticated `GET /createdb` matches a destructive token and is not sent unless listed in `classification.safe_gets`. Suspected tags come from method and name tokens (`classification.suspected_destructive_tokens`, §12); they order the work and never skip an operation by themselves, **except** a GET without an object target (Q-77).

**Send rule.** The classify stage's fixed set lets it send `unknown` writes, always on a sacrificial object; probes never send `unknown` (DR21, DR44, §10.0). The gateway reads no tags.

**Records and outputs** (`artifacts/infer/`): `volatile_masks.json` (per operation: masked paths, `baseline_unstable`), `footprints.jsonl` (`EffectFootprint` + `before/after` event ids), `tags.json` (overlay: `{version, tags_hash, tags: {operation_id: {tag, source: learned, evidence, trust_level}}, conflicts}`), `state_observations.jsonl`, `projections.jsonl`, `dep_feedback.jsonl`, `resource_feedback.jsonl` (an action's affected type from its footprint, Q-72), `infer_report.json`. Events record the allowlist hash and the tags hash they ran under (Q-19).

**Accepted risk** (v0.10 §10.1): irreversible effects outside object state (counters, e-mails) are possible; the target environment is authorized and disposable. Objects touched with an observed effect are never reused (`fresh_objects`); no reset is assumed (DR11).

**Failure handling.**

| Case | Behaviour |
|---|---|
| no recipe for the type of a write's target | write not run, tag `unknown`, reason `no_sacrificial_object` |
| snapshot GET missing for a type | footprint uses the collection only (E2-grade); if neither exists, tag `unknown`, reason `no_readback` |
| surprise (change outside the object) | as step 3; stage aborts only when liveness fails |
| `baseline_unstable` | recorded; S6 copies it; S8 sends that operation's write verdicts to `needs_review` |
| stop / budget | as §10.0; operations not reached stay `unknown` |

**Tests.** `test_unknown_ops_on_sacrificial` (§14); GET-first masks a timestamp but never `owner`/`tenant`/`status`; ordering puts suspected-destructive last; a fixture write that deletes a neighbour object aborts with `actor_unavailable` when liveness fails; `tags.json` hash changes, allowlist hash does not (`test_tags_not_in_allowlist`); precedence picks `terminal` over `mutate`; `createdb`-like GET not sent (destructive token, not in `classification.safe_gets`, Q-77); a collection GET without a destructive name is sent once and tagged `read` when no snapshot changes; projection = keys of the entry carrying the planted id; asks `may_send` with scope `classify`.

**Build order.** (1) `normalized_hash` and `compute_footprint` (pure, existing stubs); (2) `two_read_mask`; (3) `tag_from_footprint` + overlay (pure, table-driven); (4) `classify_on_sacrificial` through a fake `client`; (5) projections and state observations. Done when the custom app's operations all carry a learned or declared tag and crAPI-shaped fixtures give the `advance` edge of workflow S4's second example.

---

### 10.3 `probes` (S7) [CORE]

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
2. `order`: sort deterministically (family, operation, actor pair, field or edge). No prioritization: sequences run in that order until the request cap is reached (if one is set), then the stage ends and the report lists the intents not sent (Q-67, owner ruling 2026-12-16). Sending speed is set by run control (rate, §11.2).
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
| 429 on any step | `client` re-sends once (§11.2 rule 5); a second 429 on prefix or baseline invalidates the sequence |
| actor unavailable | attack event carries it; no verdict (contracts §7.1) |
| identity changed after an `identity_risk` attack | recorded; actor retired |
| stop / budget | §10.0; unsent intents counted |

**Tests.** Every sequence's first system step for the target object is `baseline` (or `prefix`); exactly one `attack` per sequence; F3-W adds exactly one property; F2 is only generated from `deny` cells (never from a HAR "seen under a higher role" observation, principle 8); probes never write `model_vN`; lint failure still sends and marks `expectation_missing`; tags outside the probe set send nothing; registry entry for every created object; throwaway credentials never used after the sign-up sequence; deterministic order; every intent planned; asks `may_send` with scope `probe`.

**Build order.** (1) registry + sequence records (no traffic); (2) `instantiate` for `F1.non_owner_same_tenant` and `F2.deny_cell` (the role-matrix and BOLA baselines of Phase 1, §15.2); (3) lint; (4) `run_sequence` through a fake `client`; (5) F3-W, F3-R; (6) F4; (7) F5; (8) sign-up template.

---

### 10.4 `oracle` (S8) [CORE]

**Purpose.** Judge every eligible `attack` event against the frozen model and the sequence's own evidence, and emit exactly one primary Finding per judged event plus its secondary Findings. Traffic-free and re-runnable. Semantics: `workflow.md` §7 (what is judged, D7, effect table, expectation strength, pseudocode), §8 (evidence, secondary classes, review routing); output form: contracts §6–§7 (frozen).

**Evidence for the approach.**
- Effect evidence over status codes, and readback overriding a deny status: [P] BACScan (D1, [R]) error rates of about 71 % and 87 % for response-similarity on modification BAC; [P] Doupé et al. CCS 2011 (D8, [A]) state changes after an authorization-failure redirect in 6.5 % of 18,127 Rails projects.
- A status-pattern oracle alone is noisy: [P] EvoMaster 2604.00702 (C1.2, [R]) authors' limitation "a 200 with error body yields noise"; hence E0 is never a violation (D6).
- Mined expectations to review, not to verdict: [P] Pellegrino & Balzarotti NDSS 2014 (D6): 849 of 909 property violations (93.4 %) were ordinary bugs.
- Type-level ownership with an instance created in the test: [P] Atlidakis et al. ICST 2020 (C1.1).
- One finding per judged event, ground-truth matching by the evaluator: [T] Q-45 (from [P] Klees et al. CCS 2018 via the contracts proposal).

**Interface sketch** (each a pure function of its arguments):

```python
# oracle/select.py
def judgeable(events, run) -> tuple[list[Event], NoVerdictCounts]: ...
    # origin=system ∧ step_role=attack ∧ forwarded ∧ response_complete ∧ actor available ∧ valid_request
    # first attempts with metadata.resent_as are skipped (Q-56)

# oracle/context.py
@dataclass(frozen=True)
class SequenceContext:
    attack: Event; baseline: Event | None
    readback_before: tuple[Event, ...]; readback_after: tuple[Event, ...]
    nonexistent: Event | None; registry: Mapping[str, RegistryEntry]
    masks: VolatileMask; lint: LintResult; identity_changed: bool
def load_context(attack, store, registry, artifacts) -> SequenceContext: ...

# oracle/d7.py           (class D7Classifier)       workflow §7.2
def classify(ctx, model) -> FamilyDecision: ...      # family, subtype, secondary_families, provisional, tenant_unknown
# oracle/expectation.py  (class ExpectationLookup)  workflow §5, §7.4
def lookup(decision, ctx, model) -> Expectation: ... # {tag, source, status, tier} + the element used
# oracle/effect.py       (class EffectEvidence)     workflow §7.3, v0.10 §10.2
def assess(ctx, decision, model) -> Effect: ...      # level E3–E0, response class, changed: yes|no|unknown, data_in_body
# oracle/combine.py
def verdict(effect, expectation, ctx) -> VerdictDecision: ...   # verdict + review_reason
# oracle/secondary.py
def secondary(ctx, effect, decision) -> list[SecondaryClass]: ...
# oracle/finding.py
def build(ctx, decision, expectation, effect, verdict, run, model) -> Finding: ...  # contracts §6; fingerprint §7.3
# oracle/stage.py
def stage_oracle(ctx) -> StageResult: ...
```

**Inputs.** `model_vN` (frozen; the version on each event must equal the loaded one), store events of the run, `registry.jsonl`, `artifacts/infer/volatile_masks.json` (via the model's `normalization_version`), `artifacts/probe/sequences.jsonl` (lint results, identity checks). No traffic, no analyzer artifacts, no inventory except through the model.

**Procedure.** Exactly `workflow.md` §7.5, with these module-level definitions where the workflow leaves the mechanism open:

| Step | Definition | Evidence |
|---|---|---|
| Response class | final hop's status: deny set = {401, 403, 404} ∪ `safe_status_overrides[op]`; 2xx; 3xx; 5xx and other 4xx; 429 only after a re-send (`throttled_response`) | [T] D3, DR34, Q-56 |
| Evidence level | E3 if an own-object readback (after) exists and is complete; E2 if only a collection or count readback exists; E1 if a baseline exists for comparison; else E0 | [T] DR20, v0.10 §10.2 |
| Change (E3/E2) | `before_state_hash != after_state_hash` after the volatile mask; for F3-W the candidate property's value before vs after; for F5 the state variable and declared side-effect records; deletes: object 404 after | [T] DR25, DR26 |
| Target data in body (E1 reads) | the planted object's own data appears in the non-owner's response (Q-68), decided in two tiers (Q-76): (1) the response equals the owner baseline of the same sequence after the volatile mask → served; (2) otherwise at least one **distinctive** owner-specific leaf matches by keyed hash (Q-51) → served. Distinctive: outside the type's public projection (union over its list operations), not volatile, and its value differs between this object and the other planted objects of the type; booleans and enum values never count alone; the run tag is preferred. Then the projection and expectation rules decide the verdict. Pre-existing objects never enter: every probe id comes from the registry (`valid_request` (b)). [A] based on the assumption that two independently created objects differ in at least one free-text or id-like field | [C] Autorize (fingerprint comparison, tier 1); [P] BACScan D1 (similarity alone unreliable); [T] Q-51, Q-68, Q-76, DR39 |
| Effect of writes (modification) | the change seen in the readback of the affected party's object or list (status page, in BACScan's terms): that is E3 or E2 by definition. A write with no readback stays E1 and goes to `needs_review` (Q-17) | [P] BACScan (D1); [T] DR20, Q-68 |
| Returned field set (F3-R) | flattened key paths of the response body (array indices collapsed), compared with `allowed_field_set[(op, actor context, R)]`; a disallowed field in the response alone is E1 (Q-98); `bulk_access` and sensitive-pattern hits → `needs_review` | [T] D8, workflow §5.2 |
| Expectation | the model element `lookup` used is quoted into `expectation` and into `evidence_family` (`role_matrix_cell`, `violated_invariant`, `allowed_field_source`) | contracts §6.4 |
| Lint | `expectation_missing` → verdict fixed to `needs_review` / `unknown_expectation` before any other step | [T] DR36 |
| F2 without a permitted actor | verdict fixed to `needs_review` / `no_observable` | [T] Q-69 |
| Review reason when evidence is missing | a write, delete or transition with a baseline but no readback → `write_without_readback`; any other step that no observation can decide (no baseline, no readback and no response data to compare, i.e. a 2xx at E0; F2 without a permitted actor) → `no_observable` (vocab 1.2.0) | [T] D6, Q-17, Q-69 |
| `identity_risk` | an identity change after the attack is effect evidence (E3) for that attack | [T] workflow §9 |

**Evidence levels and the response-only fallback** (moved from v0.10 §10.2; DR20, DR34). Readback comes from the API: the affected party's own GET, an echo of the new state in the write response, or a related read. Only when none exists does the oracle fall back to the response.

| Level | Evidence |
|---|---|
| E3 | readback shows the effect or its absence (non-volatile fields, 404 after DELETE) |
| E2 | a related read (collection endpoint or count) reflects the change or its absence |
| E1 | response only: non-owner response compared with the owner's baseline response from the same sequence |
| E0 | status only |

The verdict by response class and level is the table in `workflow.md` §7.3 (not repeated here, so there is one source). E0 is never a violation (D6). A deny status is safe without readback, based on the assumption that a denied request changed no state ([S] RFC 9110; [A] Joichiro); when a readback exists it is still taken and overrides the status ([P] Doupé et al. CCS 2011, by analogy for 401/403/404). Comparison inputs for E1: status, normalized body hash, body-key set, length band, and the owner-versus-non-owner difference. Precision and recall are reported per level, with benign twins measuring the false-positive rate at each level.

**Secondary finding classes** (moved from v0.10 §10.3; DR22). Separate Findings with `finding_class = secondary`, copying the primary's verdict, family, target and evidence, linked both ways (`primary_finding_id`, `linked_secondary_findings`); outside primary precision and recall unless the ground truth labels them.
- `ineffective_attempt`: 2xx with a readback showing no change.
- `existence_leakage`: the deny response for the existing object is distinguishable (status or normalized body hash) from the `nonexistent_id` response of the same actor.
- `wrong_401`: an authenticated actor receives 401 where 403 or 404 is expected.
For violation decisions 401, 403 and 404 stay equivalent (D3).

**Finding producers** (moved from v0.10 §10.6). The evaluator-facing form is frozen as `finding` 1.x in `docs/Contracts/README.md` §6 (DR41); that file is normative for field names and types, this table for producers:

| Field | Producer | Note |
|---|---|---|
| `finding_id`, `event_id`, `run_id`, `sequence_id`, `action_id`, `timestamp`, `seed` | oracle, client, pipeline | `finding_id` deterministic from `(run_id, event_id, finding_class, secondary_class)`; `action_id` = `<sequence_id>:<step_idx>`; `seed` = `runs.seed_id` (Q-44) |
| `verdict`, `review_reason` | oracle (`combine`) | D6; open `review_reason` list |
| `family`, `subtype`, `secondary_families`, `provisional`, `tenant_unknown` | oracle (`d7`) | D1, D7 |
| `expectation` {tag, source, status, tier} | oracle (`expectation`) from `model_vN` | closed tags (Q-43) |
| `evidence_level` | oracle (`effect`) | E3–E0 |
| `linked_secondary_findings`, `primary_finding_id` | oracle (`secondary`) | |
| `model_version`, `probe_template`, `target.test_actor` | probes, model | |
| `expectation_missing` | probes (`lint`, DR36) | verdict then `needs_review` |
| `isolation_mode` | pipeline | `fresh_objects` or `read_only` |
| `target` (join keys) | oracle from event, registry, model | all keys always present (Q-47) |
| `evidence_common` (`request_event`, `body_diff`, `before_after_state`) | client, store, oracle | `before_after_state` `"n/a"` for reads |
| F1: `owner_baseline_response`, `test_actor_response`, `object_id_origin`, `nonexistent_id_response` | probes, registry | event ids |
| F2: `role_matrix_cell`, `before_after_state` | `model_vN.access_policy` | the deny cell and its source |
| F3-R: `returned_field_set`, `allowed_field_set`, `allowed_field_source`, `sensitive_pattern_hit` | oracle, model | |
| F3-W: `request_body`, `readback_before`, `readback_after`, `allowed_field_source` | probes, model | |
| F4: `actor_tenant_id`, `object_tenant_id`, `list_contents`, `nonexistent_id_response` | registry, probes | |
| F5: `attempted_edge`, `violated_invariant`, `before_after_state` | probes, registry, model | |
| `fingerprint` | oracle | advisory hash, contracts §7.3 |

Store impact: the typed `findings` table and the `finding_evidence` link table (§2, Q-97; PR-8).

**Outputs.** Findings in the store; `exports/findings.jsonl` via the existing export; `review_queue.json` entries for every `needs_review` (grouped by operation or resource type so one ruling covers many, DR29); `oracle_report.json` (verdicts by family × level × expectation tag; `counts.no_verdict` by reason for `run.json`).

**Failure handling.**

| Case | Behaviour |
|---|---|
| event's `model_version` ≠ loaded model | refuse to judge the run: `stop(stage_error)` (judging against the wrong model is worse than none) |
| attack filtered out (not forwarded, incomplete, actor unavailable, invalid) | no Finding; counted in `no_verdict` by reason (contracts §7.1) |
| readback event incomplete | level falls to the next available (E3 → E2 → E1 → E0); never guessed |
| registry entry missing for an attack's object | cannot happen for a valid request (§7.1 b); if it does, `stage_error` (bug) |
| contradictory evidence (deny status, readback shows change) | readback wins → `violation` (v0.10 §10.2) |

**Tests.** Pure-function tests per table row of `workflow.md` §7.3 and §7.4 (one fixture per cell); D7 order cases of §7.2 (deny cell beats everything; anonymous never F4; tenant-unknown → F1 with flag); every Finding validates against `finding.schema.json`; re-judging the same events gives byte-identical Findings (deterministic ids); no Finding for `prefix`, `baseline`, `readback`, `nonexistent_id`, imported or crawler events; a first 429 attempt with `resent_as` gets none; E0 never `violation`; `inferred_strong` with a field inside the public projection is not a violation; secondary Findings link both ways.

**Build order.** (1) `judgeable` + `build` (Finding from fixed inputs, schema-valid); (2) `d7`; (3) `effect` for reads (E1) and writes (E3) on F1 and F2 fixtures; (4) `expectation` + `combine`; (5) `secondary`; (6) F3, F4, F5 effect rules. Done with §15.1 row 8: F1 and F2 detected on planted cases with replay.

### 10.5 Crawler (optional capture assistant, DR23)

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

---

### 10.6 Later modules (summary; semantics in `workflow.md`)

| Module | Summary | Key rule |
|---|---|---|
| `control` | file-based review queue (`review_queue.json`, entry format below, Q-95) and a kill-switch control file read through the run-control snapshot (§11.2); applying rulings is pending (Q-92) | file-based; no web UI |
| `capture` (crawler) | optional HAR capture assistant for apps with a frontend | every request fulfilled through `client`, scope-only profile, runs only when `crawler.enabled` (§10.5); capture evidence only |

**Review queue entry** (Q-95; provisional 0.x): `{entry_id, kind (binding | projection | tier | permission | field_set | constraint | conflict | finding), key (resource type or operation_id), element (the model element or finding id), evidence [event ids], proposed (status the tool proposes), decision (accept | reject | null), decided_by, decided_at}`. Entries are grouped by `key`, so one ruling covers every entry of a type or operation (DR29).

**Replay files** (S9, Q-94). For every `violation` and `needs_review` Finding, S9 writes `exports/replay/<finding_id>.http`: the whole sequence (prefix, baseline, readbacks, attack, `nonexistent_id`), each step commented with its `step_role` and `action_id`; ids returned by a create are captured into variables and reused by later steps; credentials are placeholders (`{{alice_token}}`) because tokens are never stored; bodies come from `sequences.jsonl` and `recipes.json` (stored request bodies are redacted, Q-51). It is for manual confirmation: sent by hand (REST Client, Postman, curl), it bypasses the gateway and egress guard, like a manual Burp check, and is outside the safety KPI. Automatic re-execution through `client` is pending (Q-93). [C] Burp "Copy as curl command"; Postman collection variables.

`planting`, `inference`, `probes` and `oracle` were summarised here until v0.10; they now have full sections (§10.1 to §10.4).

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
| plant (§10.1) | analyzer artifacts, imported events, allowlist, inventory | `planted.jsonl` (binding observations), `recipes.json`, tenant checks, `unplanted.json`, `dep_feedback.jsonl` | yes |
| infer (§10.2) | recipes, planted objects, analyzer artifacts, config | volatile masks, footprints, `tags.json`, state observations, list projections, `dep_feedback.jsonl` | yes |
| assemble + freeze (S6) | analyzer, plant and infer outputs, crawler trace, inventory | `model_vN` (oracle inputs), review queue entries | no |
| probe (§10.3) | `model_vN`, recipes, `f3_candidates.json`, tags, volatile masks, inventory | evidence events with `step_role`, object registry, `sequences.jsonl` | yes |
| oracle (§10.4) | `model_vN`, evidence, object registry, sequences | findings, review queue entries | no |
| report | findings, `sequences.jsonl`, recipes | review queue, exports, replay files `exports/replay/<finding_id>.http` (Q-94) | no |

**Run lifecycle (owned by `runner.py`):** make `run_id` → reset the target's log directory → configure component loggers → copy config snapshot and generated allowlist into the run folder → write the run record (including `isolation_mode`, hashes) → run the stages → drain the writer, record `queue_stats`, close the store. Traffic stages refuse to start without an allowlist, a configured isolation mode and a passing ready check (§5.5: egress guard active, allowlist present, liveness per actor). The run record stores `seed_id` from the configuration (Q-82).

**CLI:** thin: `run --config FILE --openapi FILE --har FILE… --inventory FILE [--dry-run]` runs every stage from the start and exits at the first unbuilt one (§11.3).

**Run folder:** `runs/<target>/<run_id>/` holds `run.json`, `config.snapshot.yaml`, `allowlist.generated.json`, `artifacts/`, `exports/`; `runs/<target>/store.db` holds events and findings; `runs/<target>/logs/` holds the latest run's logs.

**Isolation modes** (recorded per run, never compared across modes unknowingly): `fresh_objects` (plant per sequence; objects are left behind), `read_only` (S5 sends no writes; S7 sends reads only; Q-86); any other value is rejected (DR11). The mode comes from the configuration only; S4 never changes it. Benchmark runs reset every configuration to the same initial state on the lab side; the tool never triggers it.

**Testing:** stages tested directly with pytest against a temp target directory; one smoke test calls `main([...])` with `--dry-run`; later an end-to-end test against the custom mock with a fixture spec and HAR.


### 11.1 Stage interface and unbuilt stages (DR43)

The orchestrator (`runner.py`) can be built before the stages. Every stage is registered in `stages.py` under one interface, `run(ctx: RunContext) -> StageResult`; a stage that is not built yet is a stub whose `run` raises `NotImplementedError`.

- The entry point runs every stage in order from the first (§11.3); the earlier stages' results are in the run folder when a later stub stops the run. The runner's `--from` / `--to` range stays for tests only.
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


### 11.3 Entry point (`src/cli.py`)

**Purpose.** One command that runs the whole pipeline for a target, from the first stage, while some stages are still stubs. It adds no run semantics: at the first unbuilt stage the stub raises `NotImplementedError`, the run stops and the process exits. Everything the earlier stages produced is already in the run folder and the store, and the export is written as usual (§11.1). [T] DR43; owner rulings 2026-12-15 and 2026-12-16 (Q-70).

**Invocation.** `python -m src run --config FILE --openapi FILE --har FILE [--har FILE …] --inventory FILE [--dry-run]`, also installed as `hk261 run …` (`[project.scripts] hk261 = "src.cli:main"`). Both call `main(argv) -> int`.

| Argument | Meaning |
|---|---|
| `--config FILE` | required; the central configuration file (§12). The target, its hosts and ports and every other setting come from it; the run folder is `runs/<target_id>/<run_id>/` |
| `--openapi FILE` | required; the OpenAPI document |
| `--har FILE` | one or more HAR captures (may be omitted: the pipeline runs on the spec and inventory alone) |
| `--inventory FILE` | required; `inventory.yaml` |
| `--dry-run` | optional; overrides `dry_run` for this run (`client` records `dry_run` events and sends nothing, §5.2) |

No host argument: the host is in the configuration file (owner ruling 2026-12-16). There is no stage selection (`--from`, `--to`) and no per-stage command: every run starts at `ingest`, and the run folder already holds the results of the stages that ran. No `--profile` either: the gateway profile is chosen by the stage (`scope_only` for the crawl stage, `strict` otherwise; DR23). The runner's own `select()` keeps its range arguments for tests only.

**What `main` does.** Parse arguments → load and validate the configuration file (fails closed) → build the `RunContext` (run id, run folder, store, writer, `client` and `RunControl`) → `PipelineRunner(ctx).run()` → print status, abort reason and stage, export folder → return the exit code. No stage logic in the CLI.

**Exit codes.** 0 `ok`; 1 `degraded`; 2 usage error or invalid configuration (no run started); 4 `aborted`, reason in `run.json` `abort.reason` (`stage_not_implemented` while stages are unbuilt; also `kill_switch`, `stage_error`, …).

**Sketch** (structure only):

```python
# src/__main__.py
from src.cli import main; raise SystemExit(main())

# src/cli.py
def main(argv=None) -> int:
    args = parse(argv)                          # run --config --openapi --har… --inventory [--dry-run]
    cfg = load_config(args.config, dry_run=args.dry_run)   # ConfigError → 2
    outcome = PipelineRunner(build_context(cfg, inputs=args)).run()   # all stages, in STAGE_ORDER
    print_summary(outcome)
    return {"ok": 0, "degraded": 1, "aborted": 4}[outcome.status]
```

**Tests.** With every stage a stub: exit 4, `run.json` `abort.reason = stage_not_implemented`, `abort.stage = ingest`, export folder present. With `ingest` faked as built: its outputs are in the run folder and `abort.stage = crawl` or the next stub. Invalid config: exit 2, no run record. The CLI imports no HTTP library.

**Build order.** Can be built now: it needs only the runner, `RunControl`, the store and config validation, which exist (§15.1 row 0).

---

## 12. Configuration reference (`config/<target>/config.yaml`, the central configuration file)

One central file, passed to the entry point with `--config` (§11.3). The gateway reads only its scope keys, through the allowlist (§3, §4); every other key is read by `client`, run control or a stage. Declared destructiveness, approval scopes and approved patterns were deleted (owner rulings 2026-12-16); which tags each stage may send is fixed in `send_policy.py` (§10.0), and an operation the tester never wants sent goes in `excluded_operations`. Validation fails closed (`common/config.py`).

```yaml
target_id: ...
# --- scope: read by the gateway, through the allowlist (§3, §4) ---
target: {base_url: ...}
scope: {in_scope_hosts: [...], out_of_scope_default: block, pass_hosts: []}   # host:port; pass_hosts stays empty
undocumented_policy: null        # REQUIRED: block | allow_and_flag
extra_methods: []                # explicit additions beyond the spec (BFLA probes)
excluded_operations: []         # never sent; keyed by operation_id or "METHOD /path"
# --- everything else: client, run control, stages ---
budgets: {max_requests_per_run: 5000, rate_per_second: 10}   # max_requests_per_run: null = uncapped (Q-67); serial execution (DR28)
tls: {upstream_trust: config/<target>/certs/lab-upstream.pem}
dry_run: false
seed_id: null                    # Q-82: label of the target's start state (e.g. crapi-fresh-2026-12-18); null = unlabeled-<run start, ISO UTC>
classification:                  # DR21
  unknown_ops: classify          # classify | skip
  order: [read, create, mutate, advance, suspected_destructive]
  suspected_destructive_tokens: [delete, remove, destroy, terminate, reset, wipe, purge, logout, password, credential, token, role, deactivate, cancel, createdb, init, seed, populate, setup]   # order only, never skip
  no_creatable_target: skip      # writes with no object to run on; GETs without an object target follow Q-77
  safe_gets: []                  # Q-77: no-target GETs whose name matches a token above, sent anyway; keyed like excluded_operations
signup_probes:                   # Q-42: F3-W at sign-up
  max_throwaway_accounts: 20     # one per F3 candidate of the sign-up operation; never used as actors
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
  api_permission_discovery: false  # DR40
  seed_from_har: true            # DR38
  seed_drop_query_params: [token, code, otp, reset, session, key]
  budgets: {max_requests_per_run: 2000, rate_per_second: 5, max_unsafe_requests: 200, max_seed_urls: 200}   # null = uncapped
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
| `test_gateway_scope_only` | `decide()` takes only the request, the allowlist and the profile; a documented in-scope operation is forwarded whatever the rest of the configuration or `tags.json` says; the verdict carries no tag (DR44, owner ruling 2026-12-16) |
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
| `test_build_phase_not_judged` | S4 and S5 events carry `step_role = null` and never produce a Finding (§10.0) |
| `test_probe_sequence_shape` | every S7 sequence has exactly one `attack` step, preceded by its `prefix` and `baseline` (§10.3) |
| `test_oracle_deterministic` | re-judging the same events and model gives byte-identical Findings (§10.4) |
| `test_oracle_traffic_free` | `src/oracle` imports neither `client` nor `probes` |
| `test_cli_stub_aborts` | `run` reaching a stub stage exits 4 with `abort.reason = stage_not_implemented` and a written export (§11.3) |

---

## 15. Planning

### 15.1 Build order and next steps per module

| Order | Module | Next steps | Done when |
|---|---|---|---|
| 0 | entry point (§11.3) | `src/cli.py` + `src/__main__.py` over the existing runner | can be built now: `run` over all stubs exits 4 with a complete export |
| 1 | `inventory` | schema, loader, sessions, optional `business_rules` (schema-validated YAML), `resolve_actor`, tests | actor map resolves tokens for the custom app |
| 2 | `ingest` (HAR) | adapter, shared stage, coverage report, lab-header rejection | recorder HAR imports with 0 rejected, all entries attributed |
| 3 | recorder + RunTrace relocation | move out of `src/`, per-actor raw HAR, strip labels, sidecar writer | clean HAR passes the no-labels test |
| 4 | `spec/analyzer` c, b, a, d, e | deps first, then fields, operations, flows, resource map (Q-72) | deterministic artifacts for the custom app |
| 5b | `session` (§5.5) | acquire, inject, refresh, liveness and identity read, ready check | expired token gives `actor_unavailable`; tokens never stored |
| 5 | `client` + `egress_guard` | normalizer, admission, write-ahead, no redirects, run-control check before send, runtime guard; send policy on the planner side (§10.0) | boundary and egress tests pass; replays one workflow through it |
| 6 | sidecar join + coverage | evaluator join, unjoined reporting | first coverage report from real events |
| 7 | `model` (S6 assembly) | access policy, allowed field set, state model, mined constraints, versioning | `model_v1` frozen from recorder HAR with all three oracle inputs populated |
| 8a | `planting` (§10.1) | targets and bodies (no traffic), plant through a fake client, binding observations and recipes, tenant check, dep feedback | `recipes.json` and `planted.jsonl` for the custom app and a VAmPI fixture match the workflow S4 example |
| 8b | `inference` (§10.2) | footprints and hashing, two-read masks, tag table, classification on sacrificial objects, projections and state observations | every operation of the custom app has a learned or declared tag; `tags.json` hashed, allowlist unchanged |
| 8c | `probes` (§10.3) | registry and sequence records, F1 and F2 templates first (Phase 1 baselines), lint, sequence runner, then F3, F4, F5, sign-up | F1 and F2 sequences run on planted objects with correct step roles |
| 8d | `oracle` (§10.4) | judgeable filter and Finding builder (schema-valid), D7, effect for F1/F2, expectation and combine, secondary classes, then F3–F5 | F1 and F2 detected on planted cases with replay; Findings validate against `finding.schema.json` |
| 9 | `pipeline` | grow runner as stages land | `run --config config/custom/config.yaml …` reaches the report stage on the custom app |

**Balancing the core (2026-12-16).** Rows 1–7 are infrastructure and were scheduled first so that every request is safe before any stage sends one. The pure, traffic-free parts of rows 8a–8d do not need them and can start now against fixture artifacts: `select_targets` and `fill_body` (8a), `compute_footprint`, masks and the tag table (8b), the registry, sequence records and `instantiate` for F1 and F2 (8c), and the whole of the oracle except the store read (8d), whose output form is already frozen (`finding` 1.x). Only the traffic steps of 8a–8c wait for row 5. [T] owner observation 2026-12-16 that the core modules were the thinnest part of the design; [A] based on the assumption that the analyzer artifact shapes in §8 and the frozen contracts are stable enough to write fixtures against.

### 15.2 Schedule risk (fallback only)
Owner ruling 2026-12-13: delivery is best effort on the full pipeline; the cut line below applies only if the schedule slips.

Phase 1 ends with the roadmap's W14–W15 freeze (12/2026–01/2027), and the Phase 1 deliverables include the safety gateway, replay harness (in Phase 1: the generated replay files, Q-94; automatic replay pending, Q-93) and the four evaluation baselines (manual/Burp, role-matrix regression, random mutation, schema-based negative testing). The baselines are **outside the system** (Q-96, owner ruling 2026-12-18): the system builds its artifacts end to end, and the evaluation side runs the baselines and compares them on the same output contracts; their design belongs to the evaluation workstream. Proposed cut line: **minimum** = `inventory`, `ingest`, analyzer a to c, `client`, evaluator join and coverage (the baselines run on the evaluation side, Q-96); **stretch** = `model` freeze and `planting`; **Phase 2 / later** = `inference`, full `probes` and `oracle`. This follows the Phase 1 boundary in `research_questions.md`, which excludes the AI planner and the quantitative HITL study.

### 15.3 Milestone alignment
M3 Replay/Evidence MVP (11/2026) maps to steps 2, 3, 5; M4 Phase 1 acceptance (01/2027) maps to steps 1 to 6 plus the baselines.