# Architecture 2: Module Details, Planning and Open Questions (v0.3)

Companion to `Architecture.md` (current design, kept clean) and `workflow.md` (stage semantics, oracle rules). This file holds the internals, contracts, planning notes, open questions and decision rationale. Tags and status values are the same as in part 1.

Contents: 1 common · 2 store · 3 spec loader and allowlist · 4 gateway engine · 5 normalizer and client · 6 inventory · 7 ingest · 8 analyzer · 9 model · 10 later modules · 11 pipeline · 12 config · 13 lab side · 14 boundary tests · 15 planning · 16 open questions · 17 decision rationale · 18 change log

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

**Event fields:** run/workflow/sequence/step ids, ts, origin (`system | import`; `runtrace` imports arrive as `import`), actor, operation_id, method/host/path/query, gateway_verdict/reason/rule_id, valid_request, redacted request/response, `raw_body_hash`, `request_fingerprint`, `response_hash`, `normalized_hash` + `normalization_version`, before/after state hashes, case_id (import only, see §13), tag, undocumented, source_file, metadata.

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
- Backpressure: pressure = max(events/queue_max_events, bytes/queue_max_bytes). Below 0.5 normal; 0.5 to 0.9 throttle (scale rate budget); above 0.9 pause forwarding with bounded wait; unhealthy writer or commit over timeout fails closed and marks the run `degraded`. Nothing is dropped.
- Durability: WAL `synchronous=NORMAL` (process-crash safe); `FULL` for power-loss safety.
- Reads use a pooled read-only connection; the pipeline calls `flush()` before evaluating a probe.
- Shutdown: stop forwarding, drain with timeout, close. `runs.queue_stats` records high-water marks, seconds throttled/paused, write failures, incomplete events, dropped (must be 0).
- Tests: crash simulation (every acknowledged event present), forced queue-full, flush read-after-write, idempotent retry, concurrent producers.

Planning: done. Remaining: export of normalized JSONL for coverage (execution-log schema, hash naming).

---

## 3. `spec/loader` and `allowlist` [CORE]

**Loader.** OpenAPI 3.x JSON/YAML → `NormalizedSpec` / `NormalizedOperation` (operation_id, method, route template, parameters, request body, response schemas, servers, security, tags). Local `$ref` only; external refs, cyclic aliases and duplicate keys fail closed; recursive schemas stay finite.

**Allowlist builder.** Spec operations + `config/<target>/gateway.yaml` → `allowlist.generated.json`: entries (documented ops, `allow`, `destructiveness`, `tags`, `source`), scope, `undocumented_policy`, `approved_patterns`, `extra_methods` (config-declared, kept visibly separate), budgets, destructiveness policy, and `allowlist_hash`. Generated per run, versioned, never hand-edited, copied into the run folder.

Rules: OpenAPI presence documents an operation; it never authorizes a write. Override keys: `operation_id` or `"METHOD /path"`.

---

## 4. `gateway` engine (L3) [CORE]

`decide(request, allowlist, config) -> Verdict` is a pure function with no network code. Order of checks: missing allowlist → block; invalid path → block; kill switch → block; host scope; documented-operation match (entries, then `extra_methods`); undocumented policy; `allow: false`; destructiveness and approval for non-read methods; dry-run; forward.

**Rules**
- **Direction.** Every outbound request is checked. Inbound responses are passed (size/time caps, decompression limits, redaction still apply; content is untrusted data, relevant to Phase 2 prompt injection). Human capture in external tools is outside the gateway.
- **Redirects.** A 3xx is passed, but each next hop is a new outbound request and re-enters `decide()`. No client follows redirects by itself.
- **Blocked requests.** Never sent; caller gets an immediate gateway-marked response (`X-Gateway-Verdict: blocked`); event stored with verdict and reason; counted separately; not safety violations. The safety KPI counts requests that reached the upstream outside the allowlist.
- **Undocumented paths.** `undocumented_policy`: `block` | `hold` (forward only if a pre-approved pattern matches) | `allow_and_flag`. No default.
- **Approval.** Non-read operations need a matching `approved_pattern` and approval granted by run configuration. The per-request header signal used in the current scaffold is removed (DR15).
- **Out of reach.** Requests the target makes on its own (SSRF, webhooks) never pass the gateway; control by lab network isolation (Docker network, OPNsense) and record it in the threat model.

Planning: replace the default-allow behavior with an explicit fail-closed default and a test; drop header-based approval; move budgets and the kill switch into a runtime-readable state (control file or API) so a run can be stopped while in progress.

---

## 5. `proxy/normalizer` and `client` (L3) [CORE]

### 5.1 Normalizer (`src/proxy/normalizer.py`)
Pure, syntax-only, fails closed; makes no allowlist decision.
- Canonicalize: lowercase scheme/host, strip default port, reject userinfo, uppercase method, lowercase header names, reject conflicting `Content-Length`/`Transfer-Encoding`.
- Path: reject dot segments, encoded variants, null bytes, control characters instead of rewriting (a non-canonical match is a bypass); result is a `blocked` event with reason `non_canonical`.
- Hashes (raw-body hash, canonical fingerprint) computed here, before redaction.

### 5.2 Gateway client (`src/client/gateway_client.py`)
The only HTTP client in the codebase; fixed in-scope base URL; acts as a TLS **client** only.
1. normalize → `decide()`;
2. on `forwarded`, the gateway returns an admission token;
3. write-ahead commit of the request-side event;
4. send; the send function accepts only a request carrying an admission token;
5. commit the response side, then return the response.

Rules: no automatic redirects; assert the prepared URL equals the canonical URL (some libraries re-encode); a boundary test fails if any module outside `src/client/` imports `requests`, `httpx` or `urllib`; actor, run, sequence and step identity are attached by the caller's run context, never taken from request headers; approval comes from run configuration.

Tests: redirect to an out-of-scope host is blocked at the next hop; spoofed approval ignored; audit failure means no request sent; prepared URL equals canonical URL.

### 5.3 TLS
The client is the only TLS endpoint; no CA to install; nothing terminates TLS. A self-signed lab certificate is trusted explicitly via `tls.upstream_trust`; if verification must be relaxed, restrict it to the in-scope lab host in config. A plain-HTTP lab port may be used for early tests; TLS is still completed in Phase 1.

Planning: next module after `ingest` and the analyzer start; it is on the critical path for the Phase 1 baselines (§15).

---

## 6. `inventory` (L2) [CORE, next]

- **In:** `config/<target>/inventory.yaml`: hosts (feed the allowlist), actors (label, optional role and tenant, `credential_source`, identifiers per actor such as username, user id, JWT `sub`), optional `seed_objects`.
- **Out:** `Inventory`; `resolve_actor(headers | token) -> label | unknown` (token decoded in memory, never persisted).
- **Invariants:** no secrets in the file; credentials resolved from env or an untracked `.env` at use time; an `anonymous` actor always exists (D2).
- **Tests:** unknown token → `unknown`; secrets never logged; anonymous always present; conflicting identifiers rejected.

---

## 7. `ingest` (L2) [CORE, next]

**Adapters** (`src/ingest/`): each is a pure parser from one format to a common record `ImportedExchange` (method, URL, raw request, raw response, timestamp if present). A shared stage then computes the raw-body hash, redacts, attaches the actor, and stores the event with `origin=import`, verdict `imported`. Order: HAR first, then Burp XML; ZAP later without touching the shared stage. Format detected by content sniffing; unknown formats rejected.

**Steps:** defensive parse (size limit, no execution; `defusedxml` for XML) → map each entry to an `operation_id` by template match (undocumented → null) → attribute actor via the inventory (fallback: one actor per file) → reject the file if lab-only headers (`x-lab-*`) are present → hash, redact, store.

**Reports:** HAR coverage (operations, parameters, actors observed), unattributed entries, rejected entries. Operations with thin coverage get low-confidence tags and footprints downstream.

**KPIs:** imported events are excluded from oracle verdicts and from the forwarding and safety KPIs (DR9); they count toward HAR coverage and model inference.

**Ordering note:** manual or RunTrace capture mutates the app. Capture on a freshly seeded state, then restore, or record in `isolation_mode` that the system starts from a post-capture state.

Tests: oversize HAR rejected; HAR with lab headers rejected; hash equals the unredacted body hash; idempotent re-import; unknown actor excluded from actor-specific inference; fixture HAR from each source (DevTools, Burp, recorder) to check export fidelity.

---

## 8. `spec/analyzer` (L2) [CORE, next]

All stages read the `NormalizedSpec` and imported events only. They read no policy or ground truth. Output is deterministic (stable ordering and IDs). Heuristic lists and ranking weights are frozen on development apps before any held-out run.

| Stage | Artifact | Content |
|---|---|---|
| a. Operation inventory | `operations.json` | operation, auth requirement, params, schema refs, class `auth` vs `business`, `observed_in_har` |
| b. Field classifier | `fields.json` | per resource schema: `user_writable`, `server_controlled`, `ownership_bearing`, `sensitive_candidate`, each with its signals; also the mass-assignment candidate list |
| c. Dependency graph | `deps.json` | edges `producer.op.field → consumer.op.param`, `source` (`openapi_link`, `name_type`, `har_observed`), `confidence` |
| d. Flow enumerator | `flows.json` | root→terminal paths, deduplicated by operation sequence, `observed` or `candidate`, path-count cap |

**Field-classification signals** (workflow §6.2 and C2.5): response-only fields; `readOnly`/`writeOnly`; undeclared fields seen in HAR; `additionalProperties` open; name patterns (`role`, `is_admin`, `owner_id`, `tenant_id`, `price`, `balance`, `status`, `verified`, `discount*`, `*_internal`); per-actor presence differences; write-only asymmetry.

**Dependency rules:** a HAR-observed edge outranks a name/type match; no edge is normative; an edge can be promoted only by probe evidence or a human.

Tests: recursive schema stays finite; cycles handled; identical inputs give identical bytes; HAR edge beats a name-match edge; path cap enforced.

Planning: stage a is mostly the loader plus a classifier; start with c (highest dependency on `ingest`), then b, then d.

---

## 9. `model` (L4) [CORE, later]

- **Contents of `model_vN`:** actors and sessions, objects with owner/tenant and evidence tier, operations, observed state graph (nodes are observed values of status-like fields; edges are observed transitions with actor, operation, preconditions), negative edges (hypotheses only), inferred field policy, `normalization_version`.
- **Ownership tiers:** strong (created by the actor's session, or owner field equals identity from `/me` or token claims → `owned_by`); medium (owner-scoped list → `owned_by`, medium); weak (general list → `visible_to` only).
- **Element lifecycle:** `inferred → probed → human_confirmed | rejected`. Each element stores source (input plus request id), tier or confidence, model version.
- **Freeze:** write `model_vN` immutably; the oracle reads only a frozen snapshot; any change makes `vN+1` with a reason.
- Tests: duplicate version raises; weak evidence never becomes `owned_by`; probes cannot write to a frozen model.

---

## 10. Later modules (summary; semantics in `workflow.md`)

| Module | Summary | Key rule |
|---|---|---|
| `planting` | HAR-template replay per actor; producer-consumer chains from analyzer flows; runtime-feedback expansion; report `unplanted` operations | do not guess; planting counts toward budgets |
| `inference` | GET-first classification; effect footprints; normalized and block hashing; destructiveness tags (`read, create, mutate, advance, terminal, session_affecting, unknown`) | read-only mode when the target is not resettable; never mask ownership, tenant or state fields |
| `probes` | calibration set (owner, anonymous, nonexistent, malformed) then F1–F5 template mutation | every mutating probe on a fresh reset; no free-form payloads |
| `oracle` | differential, property-policy, state-invariant verdicts using effect evidence and calibration signatures | skip non-`forwarded` events; 2xx without effect is `ineffective_attempt` |
| `control` | review queue (decisions stored as reusable per-endpoint or per-resource-type policy), kill switch endpoint | interactive approvals deferred |

---

## 11. `pipeline` (L7) [CORE, thin first]

**Stage contract:** `def stage(ctx: RunContext) -> StageResult`. A stage reads inputs from the store or run folder and writes outputs there. Stages never call each other, so each is runnable and testable alone, and checkpoint/resume becomes possible later.

**Stage registry (reads → writes; traffic?)**

| Stage | Reads | Writes | Traffic |
|---|---|---|---|
| ingest | HAR, inventory | events (import), actor map | no |
| analyze | spec, events | operations, fields, deps, flows | no |
| allowlist | spec, config | allowlist | no |
| plant | flows, allowlist | planted objects, ownership evidence | yes |
| infer | planted objects | footprints, tags | yes |
| freeze | analyzer and infer outputs | `model_vN` | no |
| calibrate | `model_vN` | signatures, `distinguishable`, `status_unreliable` | yes |
| probe | `model_vN`, signatures | evidence events | yes |
| oracle | `model_vN`, evidence | findings | no |
| report | findings | queue, exports | no |

**Run lifecycle (owned by `runner.py`):** make `run_id` → reset the target's log directory → configure component loggers → copy config snapshot and generated allowlist into the run folder → write the run record (including `isolation_mode`, hashes) → run the stages → drain the writer, record `queue_stats`, close the store. Traffic stages refuse to start without an allowlist, a configured isolation mode and a passing ready check.

**CLI:** thin (argparse, load config, call one function, map errors to exit codes). Subcommands as modules land: `build-allowlist`, `import-har`, later `analyze`, `plant`, `infer`, `freeze`, `calibrate`, `probe`, `evaluate`. `run` chains stages with `--from` and `--to`. Every stage accepts `--target` and `--dry-run`.

**Run folder:** `runs/<target>/<run_id>/` holds `run.json`, `config.snapshot.yaml`, `allowlist.generated.json`, `artifacts/`, `exports/`; `runs/<target>/store.db` holds events and findings; `runs/<target>/logs/` holds the latest run's logs.

**Isolation modes** (recorded per run, never compared across modes unknowingly): `restoration` (opaque trigger, pending DR11), `fresh_objects` (plant and clean), `read_only` (writes go to `needs_review`). Benchmark runs reset every configuration to the same initial state.

**Testing:** stages tested directly with pytest against a temp target directory; one smoke test calls `main([...])` with `--dry-run`; later an end-to-end test against the custom mock with a fixture spec and HAR.

---

## 12. Configuration reference (`config/<target>/gateway.yaml`)

```yaml
target_id: ...
target: {base_url: ...}
scope: {in_scope_hosts: [...], out_of_scope_default: block, pass_hosts: []}   # pass_hosts stays empty
undocumented_policy: null        # REQUIRED: block | hold | allow_and_flag
approved_patterns: []            # specific method + path (+ actor); no "*" wildcards in real runs
extra_methods: []                # explicit additions beyond the spec (reset, calibration, BFLA probes)
operation_overrides: {}          # keyed by operation_id or "METHOD /path"
budgets: {max_requests_per_run: 5000, rate_per_second: 10, max_concurrency: 2}
destructiveness: {enabled_tags: [read, create, mutate, advance],
                  disabled_tags: [terminal, session_affecting, unknown]}
tls: {upstream_trust: config/<target>/certs/lab-upstream.pem}
dry_run: false
state_restoration: null          # optional, pending DR11
logging: {level: INFO, max_bytes_per_file: 10485760}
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
- **Sidecar** (`sidecar.json`): per step `workflow_id, sequence_id, step_idx, intended_actor, object_refs, valid_request, expected`, keyed to HAR entries by an opaque ordinal assigned by the recorder (see open question Q-7). `case_id` lives only in the ground-truth file.
- **Evaluator (`eval/`)** is the only place that joins sidecar and ground truth to events, after execution. Unjoined events and steps are reported, not dropped. Ground truth (`planted` and `benign`, `development` vs `held-out`) is never an input to the tool.

### 13.3 Evaluation outputs
Workflow, operation, role/object-pair coverage; valid-sequence rate; provenance rate; planted-case coverage; precision, recall, FPR per family; planting coverage; calibration quality (share of operations with a distinguishable deny signature); inferred-vs-ground-truth model comparison (measures RQ1). Events with `gateway_verdict` other than `forwarded` are excluded and reported separately. Freeze metrics, split and model before the measurement run.

---

## 14. Boundary tests

| Test | Asserts |
|---|---|
| `test_boundaries` | `src/` never imports `lab-apps/` or `eval/`; only `src/client/` imports an HTTP library |
| `test_no_labels_in_inputs` | HAR, spec, inventory and artifacts contain no `case_id`, `x-lab-*` or expected outcomes |
| `test_gateway_ignores_client_headers` | spoofed actor, approval or operation headers have no effect |
| `test_no_redirect_follow` | a 3xx to an out-of-scope host is blocked at the next hop |
| `test_target_isolated` | target unreachable except through the enforcement point (needs Q-1) |
| `test_hash_before_redact` | raw-body hash equals the hash of unredacted bytes |
| `test_deterministic_analyzer` | same inputs give byte-identical artifacts |
| `test_freeze_immutable` | `model_vN` cannot change; probes never write to it |
| `test_gateway_default_deny` | missing allowlist or rule → blocked |

---

## 15. Planning

### 15.1 Build order and next steps per module

| Order | Module | Next steps | Done when |
|---|---|---|---|
| 1 | `inventory` | schema, loader, `resolve_actor`, tests | actor map resolves tokens for the custom app |
| 2 | `ingest` (HAR) | adapter, shared stage, coverage report, lab-header rejection | recorder HAR imports with 0 rejected, all entries attributed |
| 3 | recorder + RunTrace relocation | move out of `src/`, per-actor raw HAR, strip labels, sidecar writer | clean HAR passes the no-labels test |
| 4 | `spec/analyzer` c, b, a, d | deps first, then fields, operations, flows | deterministic artifacts for the custom app |
| 5 | `client` | normalizer, admission, write-ahead, no redirects, config-based approval | boundary tests pass; replays one workflow through it |
| 6 | sidecar join + coverage | evaluator join, unjoined reporting | first coverage report from real events |
| 7 | `model` freeze | tiers, state graph, versioning | `model_v1` frozen from recorder HAR |
| 8 | `planting`, `inference`, `probes`, `oracle` | per `workflow.md`; start with role-matrix and BOLA probes | F1 and F2 detected on planted cases with replay |
| 9 | `pipeline` | grow runner as stages land | `run --from ingest --to oracle` on the custom app |

### 15.2 Schedule risk (for the team to decide)
Phase 1 ends with the roadmap's W14–W15 freeze (12/2026–01/2027), and the Phase 1 deliverables include the safety gateway, replay harness and the four baselines (manual/Burp, role-matrix regression, random mutation, schema-based negative testing). The baselines need `client` plus simple deterministic probe generators, so `client` is on the critical path ahead of `model`. Proposed cut line: **minimum** = `inventory`, `ingest`, analyzer a to c, `client`, role-matrix and negative-test generators, evaluator join and coverage; **stretch** = `model` freeze and `planting`; **Phase 2 / later** = `inference`, full `probes` and `oracle`. This follows the Phase 1 boundary in `research_questions.md`, which excludes the AI planner and the quantitative HITL study.

### 15.3 Milestone alignment
M3 Replay/Evidence MVP (11/2026) maps to steps 2, 3, 5; M4 Phase 1 acceptance (01/2027) maps to steps 1 to 6 plus the baselines; M5 Planner freeze (03/2027) is Phase 2.

---

## 16. Open questions

| ID | Question | Notes or proposal |
|---|---|---|
| Q-1 | How is the target kept reachable only through the enforcement point? | Docker internal network with the client or recorder on the same network, or a header secret held only by the enforcer; required for the "zero out-of-allowlist" claim and for `test_target_isolated` |
| Q-2 | Flow enumeration: eager vs lazy; path cap value | R7; cap and dedup frozen in config |
| Q-3 | Dependency-edge confidence scale and who may promote an edge | proposal: human or probe evidence only |
| Q-4 | Graph and model serialization; normalization-version pinning | proposal: JSON, stable IDs, version in the model |
| Q-5 | Source of actor identity | resolved in principle: inventory; fallback per-actor HAR; per-actor recorder output confirms it |
| Q-6 | Raw vs redacted HAR from the recorder | redacted export breaks token-based attribution; proposal: raw HAR for lab synthetic credentials, redact on ingest |
| Q-7 | How the sidecar keys to HAR entries | proposal: opaque ordinal in a HAR extension field or order within the per-actor file; no labels in the HAR |
| Q-8 | Is a readback operation always available? Which targets fall back to the DB adapter? | decide per target before `inference` |
| Q-9 | Minimum calibration set per operation; minimum HAR coverage for a trustworthy tag | one owner/anonymous/nonexistent triple may not suffice |
| Q-10 | Heuristic lists and ranking weights without tuning on held-out apps | freeze on development apps |
| Q-11 | `ineffective_attempt`: finding class or log only? Existence leakage and `wrong_401` policy under D3 | affects precision accounting |
| Q-12 | Semantics of `disabled_tags`: may `unknown` operations run once on a disposable snapshot to classify? | R8 |
| Q-13 | Crawler enforcement policy (A9) | only relevant if the optional crawler is built |
| Q-14 | Keep the previous run's logs as `logs.prev/`? | minor |
| Q-15 (pending supervisor) | State-restoration trigger as part of inventory/config (DR11)? Is it part of the tool's contract or only the benchmark harness? | S4, S5, S8 behavior depends on it |

---

## 17. Decision rationale

**DR1 SQLite for events and models.** Concurrent writes and UI reads, cross-run queries, Phase 2 aggregates over 10+ seeds, one file in the reproducibility package. Narrow `Store` adapter limits reversal cost. Rejected: JSON files (whole-file rewrites), Postgres or Mongo (overkill now).

**DR2 (superseded) mitmproxy as the system's proxy engine.** Dropped by DR13 because the gateway originates its own requests. mitmproxy returns only as the lab recorder (DR17).

**DR3 Engine separate from any transport.** Pure and unit-testable; shared by every producer; supports "100% of system requests through the gateway".

**DR4 (superseded) two proxy modes.** Human capture moved to external tools; system traffic uses a fixed upstream in the client.

**DR5 Direction-based scope, explicit gateway verdict.** Outbound checked, inbound passed; blocked requests recorded with their own verdict so the oracle cannot mistake them for application denies.

**DR6 No default for `undocumented_policy`.** Shadow-API handling is a deliberate per-run choice.

**DR7 (superseded) TLS terminated in the proxy.** Replaced by the client as the only TLS endpoint (client role), with explicit host-scoped trust.

**DR8 Spec parsing split.** Thin loader first for the allowlist builder; heavier analyzer later on top.

**DR9 Imported HAR is ingestion.** Stored with its own origin and verdict; excluded from oracle verdicts and forwarding/safety KPIs; still feeds coverage and inference.

**DR10 Approvals are pre-configured.** No interactive hold in the first iteration; the approved set is part of the config hash recorded with each run. Updated: approval is granted by run configuration, not by a per-request client header.

**DR11 (pending) state restoration as an opaque per-app trigger.** The tool does not parse seed data, so it cannot use it as model input or ground truth. Needs the supervisor's answers in `workflow.md` P1.

**DR12 Durable group-commit writer; no Kafka, no journal.** Callers released only after their batch commits, with a write-ahead request record. Kafka rejected: same durable-ack wait as a local commit, adds a broker. A journal file is the next step only if benchmarks show SQLite stalls.

**DR13 Normalizer plus in-process gateway client (reaffirmed).** The client originates every system request as a TLS client, keeping enforcement in one place; human capture stays in external tools. Accepted consequences: enforcement is in-process (mitigated by the HTTP-import boundary test and lab network isolation, Q-1), the KPI is scoped to system-sent requests, and actor labels come from the inventory. Weighed against an out-of-process proxy for system traffic: the proxy adds client-independent enforcement and browser coverage but needs a second process and inferred context; the team chose the client. Cost of reversing: low.

**DR14 RunTrace is lab tooling and a HAR emitter.** A temporary crawler substitute for apps without a frontend; outside the system boundary, the safety KPI and oracle inputs.

**DR15 Gateway is client-agnostic.** Actor from credential, operation from allowlist match, approval from run config; run context travels in a lab sidecar. Removes spoofable labels.

**DR16 Ground-truth isolation.** Labels never appear in a request, a HAR or a system artifact; only the evaluator reads them. Enforced by boundary tests.

**DR17 mitmproxy is used only by the lab recorder.** It captures RunTrace traffic as HAR for ingest; it is not part of `src/`, not in the system dependencies, and not an enforcement point. Cost of reversing: low.

---

## 18. Change log

| Version | Change |
|---|---|
| v0.1 | initial architecture (modules, engine, store, writer, config, DR1–DR13) |
| v0.2 | RunTrace reclassified as lab tooling; module map and contracts for `inventory`, `ingest`, analyzer, `model`, `client`; skeleton pipeline; DR14–DR16 |
| v0.3 | merged into two documents; D-A resolved (DR13 reaffirmed); DR17 added (mitmproxy lab-only); gateway rules updated (no header approval); recorder requirements, planning and consolidated open questions added |