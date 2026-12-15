# Decisions, Problems and Open Questions (v0.25)

Companion to `Architecture.md` (current design) and `architecture_indepth.md` (module details and planning). This file is the single place for what was decided, why, what is wrong today, and what is still open.

ID schemes: **DR#** decision record · **Q#** question (resolved or open) · **PR#** known problem. AU-# items refer to `related_works.md` §9.

Evidence labels (from DR32 on, every decision names its support): **[P]** research paper (`related_works.md`) · **[S]** specification, ranked with [P] · **[C]** case example from a public application (crAPI, VAmPI, Juice Shop or another documented public app; lab apps are not case examples from 2026-12-14) · **[A]** assumption, written as "based on the assumption that ..." · **[T]** earlier team decision.

---

## 1. Decision log (current state)

| ID | Decision | Status |
|---|---|---|
| DR1 | SQLite for events and models behind a narrow `Store` adapter | active |
| DR2 | mitmproxy as the system's proxy engine | superseded by DR13; mitmproxy survives only as the lab recorder (DR17) |
| DR3 | Gateway engine is a pure function, separate from any transport | active |
| DR4 | Two proxy modes (capture, reverse test) | superseded by DR13 and DR17 |
| DR5 | Direction-based scope; blocked requests recorded with their own verdict | active |
| DR6 | `undocumented_policy` has no default; unset refuses to start | active |
| DR7 | TLS terminated in the proxy adapter | superseded by DR13 |
| DR8 | Spec parsing split: thin loader, heavier analyzer | active |
| DR9 | Imported HAR is ingestion, not traffic | active |
| DR10 | Approvals come from run configuration, per stage scope, never from a client header | active (updated) |
| DR11 | State restoration as an opaque per-app trigger: reserved for Phase 2. Phase 1 assumes the target has no reset switch; `state_restoration` is rejected by config validation; the modules a Phase 2 trigger would touch are listed in the DR11 rationale (§6) | reserved (owner ruling 2026-12-14; supersedes the 2026-12-13 "optional cleanup" ruling) |
| DR12 | Durable group-commit writer; no Kafka, no journal for now | active |
| DR13 | Normalizer plus in-process gateway client; the client is the only HTTP path for system traffic | active |
| DR14 | RunTrace is lab tooling and a HAR emitter; outside the system boundary and safety KPI | active |
| DR15 | Gateway is client-agnostic; no client-specific headers | active |
| DR16 | Ground-truth isolation: labels never in requests, HAR, or system artifacts | active |
| DR17 | mitmproxy is used only by the lab recorder; not part of `src/` | active |
| DR18 | Runtime egress guard: process-level audit hook denies any socket or subprocess outside an admitted `client` request; violations abort the run | active |
| DR19 | Dependency edges are planning hints with three evidence tiers (spec, HAR-observed, runtime-confirmed) plus refuted; pruned or re-ranked automatically in the build phase only | active |
| DR20 | No DB adapter; response-based fallback with evidence levels E1/E0 | active |
| DR21 | Unknown operations are run to classify, on sacrificial objects, after creates; learned tags live in a `tags.json` overlay, not in the allowlist | active (updated) |
| DR22 | `ineffective_attempt`, `existence_leakage`, `wrong_401` recorded as secondary findings | active |
| DR23 | Crawler is a producer, not a network client; host-only scope (owner ruling 2026-12-13); field-access trace written directly, not via ingest: every browser request is fulfilled through `client` with the scope-only profile (correct host and port, redirects, budgets, kill switch, audit); the crawl stage runs only when `crawler.enabled` is true, after ingest, seeded from HAR page loads (DR38) | active (revised; redirect amendment approved, conditions under test) |
| DR24 | No calibration stage: status and body are compared with the owner baseline each probe sequence produces; volatile-field masking lives in inference | active |
| DR25 | Footprint change detection uses normalized whole-response hashing plus a flat path-level JSON diff; no Merkle or block hashing | active |
| DR26 | Footprint is the object's own GET plus its collection endpoint; the generic relation module is deferred | active |
| DR27 | Dependency edges use three tiers (spec, HAR-observed, runtime-confirmed) plus refuted; supersedes D0 to D4 in DR19 | active |
| DR28 | Execution is serial: one request in flight per run; the concurrency budget is dropped | active |
| DR29 | `control` is file-based (review queue file, kill-switch file); Burp adapter deferred; `restoration` module not built | active |
| DR30 | Flow generation is hybrid: observed HAR flows plus an on-demand shortest prefix chain per operation; no root-to-terminal enumeration | active (amended 2026-12-13: "declared workflows" removed from the tool side, they had no input; the workflow-coverage denominator stays lab-side) |
| DR31 | Inventory carries sessions per actor and optional business-logic hints in YAML: object bindings, role-to-operation lists, **field policy, safe-status overrides, partial state rules** (all Phase 1); tester-authored in Phase 1, LLM-converted candidates in Phase 2; hints enter the model as `human_confirmed` seeds; unlisted means unknown unless declared exhaustive | active (amended 2026-12-13: `field_policy` and `state_rules` no longer reserved for Phase 2) |
| DR32 | `families.yaml` is frozen and is the permanent base; workflow and architecture conform to it | active |
| DR33 | S6 assembles the oracle inputs into `model_vN` (`access_policy`, `allowed_field_set`, `state_model`) with provenance; declared beats inferred; inferred permissions are allow-only; type-level only (instances in a run-scoped object registry); tenant-bound only when creation requires a tenant | active |
| DR34 | Verdict by response class × evidence level: E0 never a violation; 401/403/404 safe at any level unless a readback shows a change; 2xx safe only with a readback showing no change; 3xx always reads back when possible | active |
| DR36 | `lint_against` = pre-probe check that the oracle's expectation exists in the named `model_vN` section (`rules` → `access_policy`, `field_policy` → `allowed_field_set`, `state_graph` → `state_model`); a failing probe still runs with `expectation_missing` and a fixed `needs_review` verdict | active |
| DR37 | Crawler unsafe-method guard under the host-only profile: separate write budget, destructive-token block, `unsafe_methods: allow | block` (default allow) | active (accepted by the owner 2026-12-14) |
| DR35 | F5 expectations without a full state graph: mined constraints (`allowed_from`, `precedes`, `single_use`, `final`, optional value bounds) give `needs_review` until a human confirms them; declared `state_rules` override; F1/F4 on a strong-tier type rule may give `violation` (tagged) | active |
| DR38 | Imported HAR seeds the crawler: `ingest` writes per-actor start pages (GET page loads) to `crawl_seeds.json`; the crawl stage (S1b) runs after ingest; guards: pages only, GET only, in-scope hosts, never HAR credentials, one-time-token and destructive-token URLs dropped, deduplicated and capped; D8 unchanged (HAR never feeds the allowed field set) | active (owner proposal 2026-12-14, guards added) |
| DR39 | Public projection replaces the per-type `public` binding: an anonymous or unscoped list makes public only the fields it returns (minus sensitive-pattern fields); the implicit-allowance check compares fields, not types; observed from the keys of list entries carrying a planted object's ID, status `inferred`, reviewed | active (accepted by the owner 2026-12-14) |
| DR40 | Crawler reachability as permission evidence: exercised from a rendered page with 2xx → inferred `allow` (allow-only, ≥ 2 sessions, reviewable); rendered but unconfirmed → `ui_visible` tag only; found only in JS bundles → discovery only; unreached → `unknown`; opt-in fallback for non-exhaustive inventories via `crawler.api_permission_discovery` (default false) | active (accepted by the owner 2026-12-14) |
| DR41 | Evaluation-facing output contracts frozen at 1.0.0 in `docs/Contracts/` (`vocab`, `run.json` RunManifest, `Event`, `Finding`); backward-transitive SemVer inside a major; closed vocabularies change only with a major tied to a families.yaml re-freeze; any change to a 1.x contract needs owner sign-off and a `CHANGELOG.md` entry; object registry, `model_vN`, review queue and build-phase artifacts stay provisional 0.x | active (accepted by the owner 2026-12-14) |
| DR42 | Phase 2 AI assistance, proposal: A1 (business document → `inventory.candidates.yaml`, reviewed before promotion) and A5 (planner/ranker writing a frozen `plan_vN` at a new stage S6b), under one rule: AI proposes before the run, deterministic code decides during it (no model call in S7–S8, every model output typed, provenance-stamped and hashed); detail in `phase2_ai_proposal.md` | proposed (Phase 2; owner 2026-12-14) |
| DR43 | Orchestrator run control: stages behind one interface (an unbuilt stage raises `NotImplementedError`; the run ends `aborted` with a reason, export still written); one run-control state owned by the orchestrator (`normal`, `throttled`, `stopped`, plus a Retry-After hold); modules push signals (client: target congestion; store: backpressure; operator, egress guard, runner: stop); `client` reads the state before every send; `stopped` latches; the rate follows AIMD under the configured ceiling and rises only after a quiet period; Retry-After overrides the rate; every change logged | accepted 2026-12-15 (Q-54 to Q-60 ruled) |

---

### 1.1 Deferred and dropped modules (record)

The other documents describe only what is built in Phase 1. This table is the single record of what was deferred or dropped, and why.

| Module or feature | Status | Record |
|---|---|---|
| `restoration` (opaque per-app reset trigger) | deferred (Phase 2); Phase 1 assumes no reset and rejects `state_restoration` | DR11, DR29, Q-40 |
| DB read adapter | dropped; readback only through the API | DR20, Q-8 |
| Calibration stage | dropped; baselines from each probe sequence | DR24, Q-9 |
| Merkle / block hashing | dropped; flat path-level diff | DR25 |
| Generic relation module | deferred; footprint = object GET + collection | DR26 |
| Root-to-terminal flow enumeration, tool-side declared workflows | dropped | DR30 |
| Burp XML and other import formats (incl. the XML-HAR converter and the JSONL event importer found in `src/`) | deferred; HAR adapter only; existing non-HAR import code is deleted, the adapter interface stays | DR29, Q-25, Q-52 |
| Web UI and interactive approvals for `control` | deferred | DR29 |
| LLM inventory adapter (business document → `inventory.candidates.yaml`, reviewed before promotion; stage S0 assist) | deferred (Phase 2), proposal A1 | DR31, DR42, Q-22, Q-33; `phase2_ai_proposal.md` §2 |
| AI planner and ranker (stage S6b, `plan_vN`; ML and LLM rankers); `llm` egress-guard class | deferred (Phase 2), proposal A5 | DR42, Q-16; `phase2_ai_proposal.md` §3 |
| Effectiveness study of the review queue | deferred (Phase 2) | project scope |

## 2. Questions resolved

| ID | Decision | Recorded in |
|---|---|---|
| Q-1 | Enforce at runtime with a process-level egress guard | DR18 |
| Q-2 | Superseded by Q-26: hybrid flow generation | DR30 |
| Q-3 | Three evidence tiers (spec, HAR-observed, runtime-confirmed); automatic prune and re-rank by runtime feedback in the build phase; normative rules still need a human or probe evidence | DR19 |
| Q-4 | JSON artifacts, stable IDs, normalization version pinned in the model | in-depth §8, §9 |
| Q-5 | Actor identity from the inventory; per-actor HAR as fallback | in-depth §6, §7 |
| Q-6 | Recorder writes raw per-actor HAR (lab synthetic credentials); `ingest` redacts on store | in-depth §13.1 |
| Q-7 | Opaque ordinal (`_seq`) per HAR entry; sidecar keyed by actor file and ordinal; no labels in the HAR | in-depth §13.2 |
| Q-8 | No DB adapter; fall back to response-based evidence levels | DR20 |
| Q-9 | Calibration stage removed; baselines come from each probe sequence; HAR trust thresholds as proposed | DR24, in-depth §10.4 |
| Q-10 | Heuristic lists and weights tuned only on development apps, frozen before held-out | in-depth §8 |
| Q-11 | Secondary classes are recorded as findings | DR22 |
| Q-12 | Unknown operations run to classify, on sacrificial objects, after creates; destructive ones can be pre-declared | DR21 |
| Q-13 | Crawler may use the least strict gateway policy but must still enforce the correct host; enforced by fulfilling every browser request through `client` | DR23 |
| Q-14 | Keep the latest run's logs only | in-depth §1 |
| Q-15 | Restoration trigger is an optimization only; the pipeline must pass with reset disabled | DR11 |
| Q-17 | An E1 verdict on a write, delete or transition is a candidate until human review; counted separately in precision | DR20 |
| Q-18 | Operations with no creatable target are skipped and reported as `skipped_by_config` unless allowed per operation | DR21 |
| Q-19 | Learned tags do not go into the allowlist. The coupling existed only because the current builder writes `destructiveness` into each allowlist entry and the engine reads it there. Tags become a separate versioned overlay (`tags.json`) read by `decide()`; precedence is declared in `gateway.yaml`, then learned, then `unknown`; the more restrictive wins on conflict. This withdraws the earlier "allowlist v2" proposal | DR21 |
| Q-25 | Trim candidates: adopted `control` file-based, Burp adapter deferred, `restoration` not built, block hashing replaced, footprint limited, dependency tiers collapsed, serial execution. Kept as is: crawler and frontend field-access (needed by the excessive-data-exposure oracle), evaluation metrics (owned by another team member) | DR25 to DR29 |
| Q-26 | Hybrid flow generation accepted | DR30 |
| Q-27 | `wrong_401` stays as a secondary finding class | DR22 |
| Q-28 | A config flag decides whether the crawler runs (`crawler.enabled`, default false) | DR23 |
| Q-30 | DR23 redirect amendment approved: the handler follows each redirect hop through the sender (each hop checked and audited, loop cap), navigations get a meta-refresh page, 307/308 are aborted, CORS preflights are answered inside Playwright. Conditions, tested by the user: `Set-Cookie` on redirect responses, IP-literal backstop, HTTPS and WebRTC/UDP | DR23 |
| Q-20 | Inventory includes the available sessions per actor and an optional `business_rules` section (object bindings such as `cart_id: user-bound`, `document_id: tenant-bound`, and authorized operations per role) | DR31 |
| Q-21 | `policy_source` is derived, not configured: no `business_rules` means `inferred`, present means `hybrid`; the run record stores `hints_hash`; the evaluator reports hybrid runs separately and does not score RQ1 inference on them | DR31 |
| Q-22 | No supervisor change needed: the inventory stays the third declared input ("where available") and gains an optional section; the Phase 2 LLM conversion falls under the planned AI work. Inform the supervisor | DR31 |
| Q-24 | Out of scope for the architecture: the system is target-agnostic and the lab app choice belongs to the lab and evaluation owner | none |
| Q-32 | Where do the oracle `requires` inputs come from (was workflow R2)? Assembled at S6 | DR33 |
| Q-33 | Is `field_policy` Phase 1? Yes, inventory YAML; Phase 2 adds the LLM adapter | DR31 (amended) |
| Q-34 | Where does `_fieldAccess` come from? Only from the system's own crawler (`origin=crawler`); ignored in imported HAR | DR23, DR33 |
| Q-35 | E0 and deny-status handling | DR34 |
| Q-36 | Can F5 work without listing the state graph in the inventory? Yes, mined constraints confirmed in review | DR35 |
| Q-23 | Crawler scope and safety KPI: host-only rules for crawler requests; KPI = 100 % of crawler requests through `client`, zero to out-of-scope hosts; the operation-level KPI applies to strict-profile traffic only | DR23, DR37 |
| Q-38 | Meaning of `lint_against` | DR36 |
| Q-40 | Restoration trigger: optional cleanup (2026-12-13), then reserved for Phase 2 with no reset assumed (2026-12-14) | DR11 |
| Q-39 | Tool-side `valid_request` for system probes: schema match except the template's single mutation, prefix producers succeeded, owner baseline succeeded; the response never decides validity | accepted 2026-12-14; `workflow.md` §7.1 |
| Q-31 | Egress guard subprocess allowlist: `allowed_executables`, empty by default, filled only by the crawl stage from config | accepted 2026-12-14; in-depth §5, §12 |
| Q-42 | F3-W at sign-up with throwaway identities, one candidate property, own-profile readback, early cut-off; other operations reuse inventory sessions | accepted 2026-12-14; `workflow.md` §6 |
| Q-43 | Closed `expectation.tag` vocabulary (Q-F in `reviews/data-contracts-freeze-proposal.md`) | accepted 2026-12-14: `declared, inferred_strong, mined, unknown`; origin in `expectation.source` (crawler included, no extra tag); `likely_violation` is a review reason; `workflow.md` §7.4 |
| Q-44 | Definitions of `seed` and `action_id` (Q-G in the same proposal) | accepted 2026-12-14: `seed` = start-state id of the run (`runs.seed_id`; field name kept as frozen in families.yaml), `action_id` = `<sequence_id>:<step_idx>`; `workflow.md` §8.1 |
| Q-45 | Unit of the result: one Finding per judged event, or one per flaw? (Q-B in the contracts proposal) | accepted 2026-12-14: one per judged event; `fingerprint` is an advisory grouping key; grouping is the evaluator's job via its ground-truth join; `docs/Contracts/README.md` §7.2–7.3 |
| Q-46 | Are `safe` judgements always written? (Q-C) | accepted 2026-12-14: a Finding for every judged **attack** step, whatever the verdict; owner baseline, prefix, readback and nonexistent-id steps are evidence, not judged; made explicit by the new `Event.step_role`; contracts §5, §7.1 |
| Q-47 | Ground-truth join granularity (Q-D) | accepted 2026-12-14: the Finding exposes every join key in `target` (operation, route template, resource type, actor and context, reference actor, object, field, edge), all always present; the evaluator chooses the granularity; contracts §6.2 |
| Q-48 | Is `model_vN` an evaluation input? (Q-E) | accepted 2026-12-14 as a conditional rule: `model_vN` stays provisional; if the evaluation member needs it (e.g. inferred vs ground-truth model, RQ1), its element record is frozen as 1.0.0 then; contracts §8 |
| Q-49 | Where contracts live and who may change them (Q-H) | accepted 2026-12-14: `docs/Contracts/` (README, vocabulary, changelog); owner sign-off per change; DR41 |
| Q-50 | Export format for evaluation (Q-I) | accepted 2026-12-14: `runs/<target>/<run_id>/exports/` with `run.json`, `events.jsonl`, `findings.jsonl` (frozen) and `registry.jsonl`, optional `findings.sarif` (not frozen); contracts §3 |
| Q-51 | Redaction of credential-named body keys that are also flaw evidence (`reviews/src-audit-2026-12-14.md` C-6) | accepted 2026-12-14: a value is stored as a hash **only where a named consumer compares it**; everything else stays `[REDACTED]`. Hashed: response-body values of non-`auth` operations on probe steps (`baseline`, `attack`, `readback`, `nonexistent_id`), because the oracle compares the attacker's value with the owner baseline of the same planted object (F1 E1 "target data in body", F3-R `returned_field_set` / `sensitive_pattern_hit`, F3-W readback before/after). Redacted: headers (`Authorization`, `Cookie`, `Set-Cookie`), query values, request bodies, bodies of `auth` operations, logs, HAR exports, import and crawler events (no comparison consumer). Hash = HMAC-SHA-256 with a per-run key that is never stored, so equality holds within a run. Evidence: [C] VAmPI book `secret` and `_debug` `password` are documented flaw data; [T] invariant 10 (only redacted content stored); [A] based on the assumption that a plain SHA-256 of a low-entropy value (a password) can be reversed by dictionary, hence the keyed, unstored hash |
| Q-52 | Non-HAR importers in `src/` (`store/export.py` `import_jsonl`, the XML-HAR branch via `proxy/har_xml.py`) | accepted 2026-12-14: deleted; HAR JSON through `ingest` is the only import path; the adapter interface stays for Phase 2 formats. [T] §1.1, DR16, DR29, Q-25 |
| Q-53 | Does S2 read crawler events? | accepted 2026-12-14: yes, `origin ∈ {import, crawler}` for operations observed and dependency edges; never for field sets (the crawler's only D8 source is `field_access.json`). [T] DR38 (S1b runs before S2), in-depth §10.5 ("inference and coverage"), D8 |
| Q-54 | Where are run-control changes logged? | accepted 2026-12-15: store table `control_events`, exported as `exports/control.jsonl` (provisional 0.x); every HTTP event carries `metadata.control = {level, rate, seq}`; nothing added to `events.jsonl` |
| Q-55 | Abort reason and throttle summary in `run.json` | accepted 2026-12-15: `run` 1.1.0 (MINOR): optional `abort {reason, stage, at, control_seq}` and `control_summary {decreases, holds, seconds_throttled, min_rate, final_level}`; `status` meanings unchanged. Applied as contracts 1.1.0 (§5) |
| Q-56 | How is a 429 handled? | accepted 2026-12-15: a 429 is a throttle signal, not a verdict. The step is re-sent once after the throttle; the first attempt stays in the store, unjudged (`metadata.resent_as`, counted in `control_summary.resent_steps`); a second 429 → `needs_review`, `review_reason: throttled_response`, never `safe`. [A] based on the owner's assumption that a server answering 429 did not process the request (not guaranteed by RFC 6585); the readback after a re-sent write is the guard. Signals come from `client`'s response path; `decide()` stays pure (DR3). In-depth §11.2 rule 5 |
| Q-57 | Latency as a congestion signal | accepted 2026-12-15: off; kept as a TODO (design in in-depth §11.2) |
| Q-58 | Which statuses are signals? | accepted 2026-12-15: 429 → throttle (+ Retry-After hold); 504 and timeouts → throttle; 502 and 503 → `stop(target_server_error)`; 500 → no signal |
| Q-59 | AIMD values | accepted 2026-12-15: beta 0.5, +1 req/s per 10 s, quiet period 30 s, stop after 5 signals at the floor, Retry-After cap 300 s; `rate_min` and `rate_max` configurable (`rate_max` defaults to `budgets.rate_per_second`) |
| Q-60 | Writer failure and budget exhaustion | accepted 2026-12-15: writer failing after `writer_retries` (5) consecutive commits → `stop(writer_unhealthy)`, run aborted (no evidence recorded); budget exhaustion ends the current traffic stage, not the run |
| Q-41 | Phase 1 cut line: fallback only; best effort on the full pipeline | in-depth §15.2 |
| Q-37 | Strong-tier ownership → `violation`; thresholds ≥ 2 objects and ≥ 2 sessions; specifications ranked with papers; tenant rule; instances not frozen | DR33, DR35 |

---

## 3. Open questions

| ID | Question | Proposal |
|---|---|---|


### 3.1 Deferred to implementation

| ID | Question | When |
|---|---|---|
| Q-16 | Egress guard classes for Phase 2: an `llm` class for the planner's API host, and a ban on subprocesses | when the planner is designed |
| Q-29 | Crawler spike: does route-and-fulfil work for navigation, cookies, redirects, CORS, service-worker blocking and the block-all-hosts backstop? Conditions under test by the user (Q-30): `Set-Cookie` on a 3xx, IP-literal backstop, HTTPS, WebRTC/UDP, redirect-loop cap. Fallback is recorded in DR23. Also pick the crawl target | when the crawler is implemented |
---

## 4. Known problems register

| ID | Problem | Where | Status / linked decision |
|---|---|---|---|
| PR-1 | Approval is read from a client header, and target configs use wildcard `approved_patterns` (`method: "*", path: "*"`), so any client can self-approve writes | `src/gateway/engine.py`, `config/*/gateway.yaml` | **closed 2026-12-13** (src audit): `decide()` takes approval from `approved_patterns` + `approval_scopes`; `validate_config` rejects `*`; no wildcard in target configs |
| PR-2 | The proxy addon trusts client headers for actor, `valid_request`, `operation_id`, `case_id`; `case_id` reaches the target | `src/proxy/addon.py`, RunTrace | open; DR15, DR16; lab side now |
| PR-3 | RunTrace's client follows redirects (`urlopen`) | `src/proxy/client.py` | open, low; lab-only after DR14 |
| PR-4 | Kill switch is fixed at startup by an environment variable; `KillSwitch` class unused; no runtime control | `src/proxy/addon.py`, `src/gateway/kill_switch.py` | open: design fixed by DR43 (kill switch read from the run-control snapshot before every send); code pending |
| PR-5 | Budget counts blocked requests; `configure()` swaps state with `__dict__.update`; response hash covers possibly compressed bytes | `src/proxy/addon.py` | open, minor; moot if the addon is rewritten as the recorder |
| PR-6 | RunTrace client lives under `src/`, and `mitmproxy` is a system dependency | `src/proxy/client.py`, `pyproject.toml` | **closed 2026-12-13** (src audit): client and addon now under `lab-apps/tools/recorder/`; `mitmproxy` is in the `lab` extra |
| PR-7 | HAR export redacts `Authorization`, so token-based actor attribution would fail | `src/proxy/har_export.py` | open; Q-6 |
| PR-8 | Store rejects unknown event fields and has no typed evidence table, which `proposal.md` extensibility needs | `src/store/store.py` | open; DR31 |
| PR-9 | `families.yaml` is marked frozen while its decisions are pending; D3 needs the secondary-class clause | `docs/Taxonomy/families.yaml` | **closed 2026-12-13**: re-frozen with final D1–D8 (D3 clause, D6 2xx rule); DR32 |
| PR-10 | `Oracle_BOLA` flags only when both owner and tenant differ (misses same-tenant non-owner) and flags on 2xx alone | `docs/Taxonomy/README.md` | **closed 2026-12-13**: README rewritten as a guide to families.yaml |
| PR-11 | WSTG mapping: ATHZ-02/03/04 conflated; evidence link for C02 points to INFO-01 | `docs/survey_and_boundary.md` | open; AU-3 |
| PR-12 | Non-overlap matrix and Gap 2 wording outdated against EvoMaster and BACScan | `survey_and_boundary.md`, `research_gaps.md` | open; AU-1, AU-2 |
| PR-13 | References [7] to [9] in the project description cannot be verified | project description | open; AU-11 |
| PR-14 | `research_questions.md` contains a splice (RQ3 cut off, RQ1 repeated, dangling heading) | `docs/research_questions.md` | open; AU-13 |
| PR-15 | Boundary freeze names crAPI as primary range; `proposal.md` puts ShopFlow and TenantDesk first | `survey_and_boundary.md`, `proposal.md` | open, low; lab and evaluation owner |
| PR-16 | `workflow.md` and `families.yaml` assume reset and DB readback in places | `workflow.md` C2, §5.1 | **closed 2026-12-13**: workflow.md v0.2 |
| PR-17 | Target gateway configs still set `max_concurrency: 2` and the addon code keeps a concurrency budget | `config/*/gateway.yaml`, `src/proxy/addon.py` | **closed 2026-12-13** (src audit): no `max_concurrency` in configs; addon moved to the lab |
| PR-18 | Inventory loader rejects unknown keys and allows one credential source per actor; DR31 needs `sessions`, optional `business_rules` and preserved reserved keys | `src/inventory/loader.py` | open; DR31 |
| PR-19 | The host-block backstop test uses a hostname (`localhost`); the lab targets are loopback IP literals, which resolver rules may not cover | `tests/capture/dr23` | open; verify, fall back to a dead-proxy launch option |
| PR-20 | `/users/` and `/users` normalise to the same path; the client must forward the canonical path so the decided and sent paths agree | normalizer, engine, client | open; client contract |
| PR-21 | `src/capture` crawler has no redirect handling and no host-block backstop; must not be run until rebuilt on `client` | `src/capture/` | open; DR23, Q-30 |
| PR-22 | Target inventories do not follow the documented schema (hosts as strings, one credential source, no sessions); `anonymous` is added by the loader, so D2 holds | `config/*/inventory.yaml` | open, low; PR-18 |
| PR-23 | Lab ground truth: many cases list `expected_safe_status: [403]` only (D3 makes 401/403/404 equivalent); AUTHZ-113 (separation of duties) is primary F5 but D7 makes a user-context prohibition F2; other F5/F2 cases need the D7 order re-checked | `lab-apps/custom_1/cyber-range/ground_truth/` | open, lab and evaluation owner |
| PR-25 | Implementation lags the v0.2/v0.3 contracts; see `reviews/src-audit-2026-12-13.md` (model holds instances, Finding lacks D7 flags, no egress guard, crawler uses the lab `SafetyGateway`, `collect_flows` takes declared workflows, no tag overlay) | `src/` | open |
| PR-26 | Code must follow the 2026-12-14 rulings: config validation rejects `state_restoration`; `isolation_mode` drops `restoration`; the crawl stage, when added to `STAGE_ORDER`, sits after ingest and reads `crawl_seeds.json`; `ingest` writes the seed list | `src/pipeline`, `src/common/config.py`, `src/ingest`, `src/capture` | open, medium |
| PR-24 | `stateful_api_testing_plan.md` contradicts the three-input rule, DR11, D6 and D7 | `docs/` | mitigated 2026-12-13: superseded banner; kept because `GroundTruth_Metrics_Coverage.md` links to it |

Retracted: an earlier note that `decide()` is default-allow and that `redact_payload()` is a pass-through stub is no longer accurate. The current engine blocks on a missing allowlist, an undocumented operation and the kill switch, and `redact_payload()` is implemented.

---

## 5. Pending amendments to other documents

**`workflow.md`:** all nine amendments listed in v0.11 (reset precondition, `disabled_tags` scope, evidence-level mapping, DB adapter removal, crawler enforcement, calibration removal, inventory row and principle 1, footprints and flat diff, serial execution, hybrid flows) are **applied in v0.2** (2026-12-13), together with DR32–DR35.

**`families.yaml` and taxonomy:** D3 clause and the 2xx-without-effect rule are in the frozen file; the README is rewritten (PR-10 closed). Remaining: WSTG mapping (ATHZ-02/03/04, APIT-03, BUSL-02/05) in `survey_and_boundary.md` (PR-11).

**Output contracts (DR43, accepted 2026-12-15): applied 2026-12-15** as contracts 1.1.0 in `docs/Contracts/`: `run-1.1.0.schema.json` (optional `abort`, `control_summary`; `abort` required when `status = aborted`), `vocab-1.1.0.yaml` (`review_reason: throttled_response`, open list `abort_reason`; closed lists unchanged), README §0, §3, §4, §8, §9, CHANGELOG and `examples/run.aborted.example.json`. 1.0.0 files kept unchanged. Remaining in code: `src/store/contracts.py` still pins 1.0.0; bumping it needs the store tests to read `vocab-1.1.0.yaml` and a 1.1.0 example, and the export to write `abort`, `control_summary` and `control.jsonl`. `workflow.md` §7.3 429 row: applied.

**Code and config (not documents):** store typed findings and evidence tables (PR-8, in-depth §10.6); inventory loader for the DR31 keys (PR-18); `anonymous` in target inventories (PR-22).

---

## 6. Decision rationale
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

**DR11 history.** First pending the supervisor's answers; ruled optional cleanup on 2026-12-13; re-ruled reserved for Phase 2 on 2026-12-14 (below). Throughout, the tool treats a trigger as opaque and never parses seed data.

**DR12 Durable group-commit writer; no Kafka, no journal.** Callers released only after their batch commits, with a write-ahead request record. Kafka rejected: same durable-ack wait as a local commit, adds a broker. A journal file is the next step only if benchmarks show SQLite stalls.

**DR13 Normalizer plus in-process gateway client (reaffirmed).** The client originates every system request as a TLS client, keeping enforcement in one place; human capture stays in external tools. Accepted consequences: enforcement is in-process (mitigated by the HTTP-import boundary test and lab network isolation, Q-1), the KPI is scoped to system-sent requests, and actor labels come from the inventory. Weighed against an out-of-process proxy for system traffic: the proxy adds client-independent enforcement and browser coverage but needs a second process and inferred context; the team chose the client. Cost of reversing: low.

**DR14 RunTrace is lab tooling and a HAR emitter.** A temporary crawler substitute for apps without a frontend; outside the system boundary, the safety KPI and oracle inputs.

**DR15 Gateway is client-agnostic.** Actor from credential, operation from allowlist match, approval from run config; run context travels in a lab sidecar. Removes spoofable labels.

**DR16 Ground-truth isolation.** Labels never appear in a request, a HAR or a system artifact; only the evaluator reads them. Enforced by boundary tests.

**DR17 mitmproxy is used only by the lab recorder.** It captures RunTrace traffic as HAR for ingest; it is not part of `src/`, not in the system dependencies, and not an enforcement point. Cost of reversing: low.

**DR18 Runtime egress guard.** In-process enforcement is only a convention unless something denies the alternatives at runtime. A Python audit hook plus an admission context variable makes any connection outside an admitted `client` request an abort. Weighed against deployment-only network isolation: the guard works on any host and is testable in CI, but only guards this process; container or OPNsense egress rules remain optional defense in depth. Cost of reversing: low.

**DR19 Dependency edges are planning hints.** They choose which sequences to try, so automatic pruning and re-ranking from runtime feedback is acceptable in the build phase and frozen at model freeze. Refutation needs two independent failures with satisfied preconditions; refuted edges are kept and retested. Normative rules keep the human or probe-evidence requirement.

**DR20 No DB adapter; response-based fallback with evidence levels.** The system cannot assume access to the target's database. Readback comes from the API; when absent, the verdict falls back to the response and is labelled E1 or E0. Risk: response-based oracles are known to be error-prone on modifications, so writes at E1 are reviewed by a human (Q-17) and precision is reported per level.

**DR21 Unknown operations are classified by running them.** Reset is not mandatory (DR11 is pending), so classification uses sacrificial objects, orders destructive operations after creates, and honors pre-declared destructive operations in `gateway.yaml`. Learned tags live in a separate versioned `tags.json` overlay read by `decide()`; the allowlist is not regenerated (Q-19). Accepted risk: irreversible non-object effects.

**DR22 Secondary finding classes.** `ineffective_attempt`, `existence_leakage` and `wrong_401` are reported as findings, separate from the five families, so they are visible without distorting precision and recall.

**DR23 Crawler is a producer, not a network client (revised).** The goal is that 100% of crawler requests are guarded before they are made. That holds only if the request is originated by the gateway path, so the browser must not open its own connections. A Playwright route handler normalizes each browser request, sends it with `client` under the `scope_only` profile, and fulfils the browser with the response; redirects are handled by the handler itself, because tests showed that a fulfilled 3xx is followed by the browser without re-entering the handler: fetch and XHR redirects are followed through the sender (each hop checked and audited, with a loop cap), navigation redirects are answered with a meta-refresh page so the next hop is a fresh browser request, 307 and 308 are aborted as unsupported, and CORS preflights are answered by Playwright itself so no OPTIONS reaches the server. The policy stays the least strict one, as decided in Q-13: correct host and port, redirect re-check, budgets, kill switch, audit, with no operation allowlist, destructiveness gate or approval. Because nothing should need a real connection, the browser is also launched with all hosts blocked as a backstop. The crawler lives in `src/capture/` and depends on `client`; the gateway engine stays pure (DR3), so merging the crawler into the engine is not needed to get the guarantee. Consequences: the browser's parallel requests are serialized through the client (DR28); WebSockets and streaming are unsupported; UI actions can still mutate state without a destructiveness gate; crawler events are capture evidence like imports, never probe evidence. The crawler stays in scope because the frontend-derived allowed-field-set oracle for excessive data exposure depends on it, and it runs only when `crawler.enabled` is true. A spike (Q-29) must confirm the approach works with navigation, cookies, CORS and service workers. Cost of reversing: low.

**DR24 No calibration stage.** Calibration probes existed to learn how the app expresses allow and deny. Since the evidence compares both status and body against the owner's own response from the same sequence, deny signatures are not required, and an indistinguishable response is simply E0. Three things calibration did survive, folded elsewhere: the owner baseline (first step of every probe sequence), volatile-field masking (two owner reads, in `inference`), and the nonexistent-id request that `existence_leakage` needs (a step in the F1/F4 templates). Dropped: the `signatures` artifact, the `distinguishable` and `status_unreliable` flags, malformed-input probes and the calibration-quality metric. Accepted risk: an app that returns 200 with an error body for denials relies on body comparison; if the body carries no distinguishing data the verdict is E0 and goes to review. Cost of reversing: low.

**DR25 Flat diff instead of block hashing.** The Merkle-style design localized changed paths by comparing hash trees. A flat JSON diff of normalized before and after bodies gives the same changed-path set at lab scale with far less code; a normalized whole-response hash still serves as the cheap equality check. Cost of reversing: low.

**DR26 Footprint limited to the object's GET and its collection.** The generic relation module scored which reads relate to which writes. For Phase 1 the affected-party readback needs only the object's own GET and the collection endpoint (for list contents and counts). Related-object reads are added only where the dependency graph declares them. Accepted risk: side effects on unrelated objects are missed and routed to `needs_review`.

**DR27 Three dependency tiers.** D0 to D4 distinguished cases that never changed a decision. The basis (`name_type` vs declared link) is kept as an attribute and the observation count breaks ties.

**DR28 Serial execution.** Stateful mutation cannot run concurrently on shared state, so a concurrency budget only added a path for error. Rate limit, request cap and kill switch remain.

**DR29 File-based control, Burp deferred, no restoration module.** A web UI and queue API are Phase 2 human-in-the-loop work; Phase 1 needs a reviewable file and a switch the gateway reads at runtime. HAR is the only input format required; the adapter interface stays. The restoration trigger is pending the supervisor and the design does not depend on it, so only the config key is reserved.

**DR30 Hybrid flow generation.** RESTler grows sequences at runtime and prunes combinations the service refuses; RestTestGen uses its dependency graph to order operations and updates it during generation; Morest updates its graph from execution feedback. None enumerates every root-to-terminal path. Here, planting needs only the shortest dependency chain per resource type, and the workflow-coverage KPI is counted against declared workflows, so eager enumeration with a cap would add cost and silently drop flows at the cap. `flows.json` holds observed HAR flows and declared workflows; `prefix(op)` computes the shortest dependency-satisfying chain on demand, preferring higher-tier edges, with deterministic tie-breaks so a given input always gives the same suite. Spec-only candidate flows are an optional capped report. Hidden preconditions are still learned at runtime (400/409 queues the operation after another). Cost of reversing: low.

**DR31 Inventory with sessions and optional business-logic hints.** Sessions per actor (several allowed, by credential source, never raw tokens) let the system test session boundaries and attribute traffic. The optional `business_rules` section gives object bindings and role-to-operation lists in YAML; it should raise precision when present and the system must still work when absent. In Phase 1 the tester writes the YAML. In Phase 2 an LLM may convert business documents into the same YAML, but the output is stored as a `candidate` with its source document hash, model and prompt version, and becomes `human_confirmed` only after human review; no live LLM runs during a test run. Hints enter the model as `human_confirmed` seeds with source `inventory`. A role-to-operation list is closed-world only if the role declares `exhaustive: true`; otherwise unlisted operations stay unknown (never deny). Hints for lab apps are authored independently of the ground truth and never reference planted flaws. Whether hints raise precision is a hypothesis, measured by comparing runs with and without them. Cost of reversing: low.


**DR11 (re-ruled 2026-12-14) Restoration reserved for Phase 2.** Owner ruling: keep the trigger for Phase 2; the current implementation assumes no reset switch is provided. Phase 1 therefore uses fresh, tagged, left-behind objects only, and config validation rejects `state_restoration` so no run silently counts on cleanup. Evidence: [T] DR21 (the design works without a reset); [C] public apps differ: VAmPI ships an unauthenticated `GET /createdb` that creates and populates the database, crAPI's OpenAPI document declares no state reset, so a reset cannot be assumed and, where present, can look like an ordinary GET; [A] based on the assumption that leftover tool-created objects do not change later verdicts, because each sequence works on its own objects. Modules a Phase 2 trigger would touch (moved here from Architecture §4.1 on 2026-12-14): `probes` (cleanup at `reset_granularity` boundaries, never mid-sequence); a new `restoration` runner (trigger, ready check, verification by reference reads → `reset_failure`); `client` and `gateway` (an `http` trigger as a `control`-class request with its own allowlist entry and budget, excluded from coverage and verdicts); `egress_guard` (a `command` trigger needs Q-31's `allowed_executables`); object registry (restoration epochs, no reuse across epochs); `oracle` (readbacks finish before a restore; `reset_failure` → no verdict); actor sessions (re-login and liveness after a restore); `pipeline` (isolation mode, ready check, restore time); `store` (control events, counts); `control` (kill switch before each trigger). Never touched: `ingest`, analyzer, S6, `model_vN`. Cost of reversing: low.

**DR36 `lint_against`.** Evidence: [T] D6; [T] owner accepted the proposal 2026-12-13; [A] based on the assumption that lint-failed probes still produce evidence worth reviewing, and that their count shows where inventory hints help most. Cost of reversing: low.

**DR37 (accepted 2026-12-14) Crawler unsafe-method guard.** The owner ruled host-only scope for crawler requests because the allowlist describes API operations, not pages. Host-only alone would let a crawler POST anywhere on the host. Evidence: [S] RFC 9110 §9.2.1 (GET, HEAD, OPTIONS are safe methods); [P] EvoCrawl NDSS 2025 (form submission gives 5× more successful submissions and +59 % coverage, so writes cannot simply be blocked without starving the field-access trace); [P] BACScan CCS 2025 and Black Widow S&P 2021 crawl with state-changing requests; [A] based on the assumption that crawl identities, a write budget and the destructive-token list keep crawler writes within what an authorized, disposable test environment can absorb. Cost of reversing: low.

**DR38 HAR seeds the crawler.** Owner proposal 2026-12-14: HAR from S1 counts as a source for the frontend crawler, since it is captured with benign intent. Adopted as a **seed** source, with guards; not as a trust source. Evidence for seeding: [P] Elbaum et al., IEEE TSE 31(3) 2005 (test suites built from real user-session data were more effective overall than the white-box techniques compared, and found different faults); [C] Rapid7 AppSpider imports recorded traffic, HAR included, and can restrict a scan to recorded URLs (vendor documentation). Evidence for the guards: [S] RFC 9110 §9.2.1 (only GET, HEAD, OPTIONS are safe); [C] VAmPI's `GET /createdb` changes state, so even GET seeds are filtered; [A] based on the assumption that HAR cookies and tokens belong to the capture session and may be stale or belong to another person, so the crawler always logs in with inventory sessions. Why not trust: [T] D8 (HAR never trusted for the allowed field set); [P] EDEFuzz ICSE 2024 and Mockingbird ASE 2025 (exposure is what is sent minus what the frontend uses, so a HAR response cannot be the reference); [C] crAPI Challenge 5 and VAmPI `/users/v1/_debug` leak in ordinary responses; [P] Xu & Stoller 2014 (normal-use logs can hold grants that should not exist). Limit: [S] RFC 3986 §3.5 (URL fragments stay in the browser), so single-page apps yield few page seeds. Cost of reversing: low.

**DR39 (accepted 2026-12-14) Public projection.** Found while replacing lab examples with VAmPI: its unauthenticated `GET /books/v1` lists every book as `{book_title, user}`, while `GET /books/v1/{book_title}` returns `secret`, which the README reserves for the owner. A per-type `public` flag would mark books public and turn VAmPI's documented BOLA into `safe` or `needs_review`. Evidence: [C] VAmPI OpenAPI document and README (checked 2026-12-14); [P] Atlidakis et al. ICST 2020 (user-namespace rule, unchanged for fields outside the projection); [A] based on the assumption that what an app shows in an anonymous or unscoped list is meant for everyone, except fields matching the sensitive-pattern list. Clarified 2026-12-14 after the owner asked how it is inferred: by observation, not semantics. The projection is the key set of the list entry that carries a planted object's ID, read as `anonymous` (unsecured lists only) and as a second actor; it is `inferred` and reviewed. The observation can be a leak itself ([C] VAmPI's anonymous `_debug` returns passwords), hence the sensitive filter. Alternative: `public` from the inventory only, with VAmPI's book BOLA at `needs_review`. Cost of reversing: low.

**DR40 (accepted 2026-12-14) Crawler reachability.** Owner ruling: a fallback for non-exhaustive inventories behind a switch; default `false` because the allow rests on an assumption and the tester should opt in. Owner question 2026-12-14: are endpoints reachable from a session's crawl usable by that session? Proposal: only an exercised 2xx counts, as an inferred allow. Evidence: [P] BACScan CCS 2025 (the victim's crawled requests are its legitimate baseline); [P] Xu & Stoller 2014 (absence is no deny; observed grants can be flaws, so the allow is inferred and reviewable); [C] Juice Shop "Admin Section" (Broken Access Control; an admin route shipped in every user's frontend), so rendered or bundled routes are never permission evidence; [T] D8 (static bundle analysis is not a source). [A] based on the assumption that what the app's own UI runs successfully for an actor is intended for that role. Cost of reversing: low.

**DR41 (accepted 2026-12-14) Output contracts frozen.** The evaluation workstream needs stable inputs before S6–S8 exist. The owner accepted the four evaluation-facing contracts of the review note `data-contracts-freeze-proposal.md` (vocabulary, RunManifest, Event, Finding) and all its recommendations (Q-45 to Q-50); the object registry, proposed as a fifth, was not accepted and stays provisional. Evidence: [C] consumer-driven contracts (Robinson 2006): fix what the consumer reads, keep producers free; [P] Klees et al., CCS 2018 ("ground truth, according to bugs discovered, should always be primary"): hence join keys in `target` and an advisory fingerprint only; [S] SARIF 2.1.0 `result.kind` (`pass`, `fail`, `review`) mirrors D6 and supports recording `safe`; [C] OWASP Benchmark (TPR − FPR needs TN/FP) and VAmPI's vulnerable on/off switch also need `safe` results; [S] Semantic Versioning 2.0.0; [C] Confluent Schema Registry BACKWARD_TRANSITIVE rule (optional fields may be added, required ones not). `Event.step_role` is new (approved by the owner 2026-12-14): it is how Q-46 (only attack steps judged) becomes checkable from the export; the roles are the steps named in `workflow.md` §6. [A] The fingerprint components are based on the assumption that they match how ground truth distinguishes cases; they are advisory and can change in a minor release.

**DR42 (proposed 2026-12-14, Phase 2) AI assistance.** Owner selected A1 and A5 from the candidates in `reviews/ai-assist-and-inventory-proposal.md` as the Phase 2 proposal; A2, A3, A4, A6 and A8 not adopted for now; a model as the oracle rejected. Governing rule and design in `phase2_ai_proposal.md`. Evidence: [P] Vatsa, Hall, Eiers (preprint 2025): reasoning LLMs rebuild access policies with 86–94 % equivalence but predict allow/deny at 59–68 %, and drift to over-permissive policies → models write candidates, humans confirm, code applies; [P] Xiong, Zhang (preprint 2026): an LLM triage agent dismissed 22 % of true vulnerabilities → no model verdicts; [P] BACFuzz (preprint 2025): LLM chooses parameters, deterministic oracle; [P] RESTGPT ICSE-NIER 2024 (97 % precision rule extraction from OpenAPI text) for A1; [P] ARAT-RL ASE 2023, AutoRestTest ICSE 2025, ChatAFL NDSS 2024 for A5; [P] Sainz et al. EMNLP Findings 2023 (contamination; public apps reported separately). [A] Based on the assumption that a ranker rewarded by oracle verdicts transfers from coverage-oriented REST testing to authorization flaws; this is what RQ2 tests. Contract impact: closed vocabularies unchanged (promoted elements are `source: inventory`); `run.json` gains optional fields (MINOR). Cost of reversing: low (nothing built).

**DR43 (accepted 2026-12-15) Orchestrator run control.** Owner proposal 2026-12-15: build the orchestrator before the stages, with a push-based global kill switch and throttle. Adopted with these rulings from the owner: (1) unbuilt stages raise `NotImplementedError` and the run ends `aborted` with a reason, not a crash, so the demo export stays readable; (2) one run-control state instead of a stop flag and a throttle flag that can disagree (the owner's example levels 100/70/50/25 % were illustration only); (3) modules push signals, the client pushes target signals and the store only backpressure; (4) the client reads the state before every send, because a push alone does not stop requests already queued; (5) `stopped` latches, anyone may lower the rate, only the orchestrator raises it after a quiet period, and every change is logged; (6) the rate follows AIMD as in TCP congestion control, and a server's Retry-After overrides it. Details: in-depth §11.1 and §11.2.
Reconciled with earlier text: the kill-switch check in `decide()` keeps its place but reads the run-control snapshot instead of an environment variable fixed at startup (PR-4); the DR29 kill-switch file stays as the operator's input and becomes a pushed `stop`; the writer's backpressure band (0.5 to 0.9) now pushes a signal instead of scaling the rate itself, and its pause band stays a local bounded wait; the egress-guard abort (DR18) becomes `stop(egress_violation)`; `budgets.rate_per_second` becomes the AIMD ceiling. Serial execution (DR28) fixes the window at one request, so AIMD acts on the rate.
Evidence: [P] Jacobson, SIGCOMM 1988 and [S] RFC 5681 §3.1 (halve on congestion, add slowly) for the control law and beta = 0.5; [P] Chiu & Jain 1989 (AIMD converges to an efficient, fair point for any 0 < beta < 1); [S] RFC 5681 §3.2 and RFC 6582 (one reduction per loss event) for coalescing; [S] RFC 9110 §10.2.3, §15.6.4 and RFC 6585 §4 for Retry-After on 429 and 503; [S] RFC 9110 §15.6.1 and [P] RESTler (ICSE 2019) for excluding 500; [S] RFC 9110 §9.2.2 for not retrying single non-idempotent requests; [S] RFC 6298 and [P] TCP Vegas 1995 / [S] RFC 6817 for the optional latency signal; [C] Kubernetes HPA stabilization window for the quiet period; [P] Martin 1996 (dependency inversion) for the `ControlPort` in `common`. Checking right before the send follows the same reasoning as placing the gateway in the request path (DR13): [A] based on the assumption that only a check at the send point gives the stop guarantee. Every numeric default except beta is [A] (Q-59). Contract impact: none on the frozen files; proposals Q-54 to Q-56. Cost of reversing: low (nothing built).
Owner rulings 2026-12-15 (Q-54 to Q-60): separate `control.jsonl`; `run` 1.1.0 accepted; 429 is a throttle signal, not a verdict; latency signal off (TODO); 502 and 503 stop the run as server-side problems, 504 throttles as a timeout; AIMD values accepted with configurable floor and maximum; a writer failing after retries aborts the run. "The gateway pushes" is implemented by `client`'s response path, since `decide()` is pure and never sees responses (DR3). Audit additions: a 429 says nothing about authorization, so the step is re-sent once and a repeated 429 is `needs_review`, never `safe` (confirmed by the owner 2026-12-15; the first attempt is kept unjudged; that a 429 means the request was not processed is [A], guarded by the readback); stopping on 503 is conservative, because RFC 9110 §15.6.4 describes a usually temporary condition.

**DR32 families.yaml is the base.** The taxonomy was re-frozen with final rulings D1–D8; since then the workflow and the architecture are changed to fit it, never the reverse. Evidence: [T] project owner's decision, 2026-12-13. Cost of reversing: high (every oracle contract follows from it).

**DR33 S6 assembles the oracle inputs.** families.yaml states what each oracle requires (`access_policy`, allowed field set, `business_state_graph` + `invariants`) and leaves the source to the architecture. S6 builds each one from the three inputs and build-phase observations, with provenance per element. Evidence: [T] D6 (no expectation → `needs_review`) and D8 (field-source order); [P] Xu & Stoller 2014 (logs are a lower bound on entitlements and can contain grants that should not exist), hence inferred permissions are allow-only and below declared ones; [P] Atlidakis et al. ICST 2020 (user-namespace rule) for the type-level ownership rule plus instances created inside the test sequence; [S] OpenAPI `security`, `readOnly`, `writeOnly`. Tenant rule: [T] D2 and D7 extended from actors to object types (owner's ruling); [A] based on the assumption that an object type whose creation does not require a tenant is not meant to be isolated per tenant. Thresholds (≥ 2 sessions): [A] based on the assumption that two independent observations separate a rule from coincidence. Cost of reversing: medium.

**DR34 Response class × evidence level.** Evidence: [T] D3, D6, Q-17; [S] RFC 9110 (401 "has not been applied"; 403 "refuses to fulfill"); [A] based on the assumption that an app answering 401, 403 or 404 changed no state, and that a 2xx with no change can be an intended mechanism (owner's assumptions); [P] Doupé et al. CCS 2011 (state changes after authorization-failure redirects in 6.5 % of 18,127 Rails projects) for the safeguard that a readback overrides a deny status and that 3xx always reads back; for 401/403/404 the support is by analogy; [P] Pellegrino & Balzarotti NDSS 2014 (93.4 % of outside-oracle violations were ordinary bugs) for keeping 2xx writes without readback at `needs_review`. Cost of reversing: low.

**DR35 Mined F5 constraints, confirm-don't-author.** Evidence: [P] Pellegrino & Balzarotti NDSS 2014 (black-box patterns "repeatable singletons" and "waypoints detour" inferred from traces; 93.4 % of flagged violations were not vulnerabilities, so human review is needed); [P] BLOCK, ACSAC 2011 (state invariants mined black-box from traffic); [P] Synoptic, FSE 2011 (temporal invariants holding in every trace); [P] Daikon 2007 and Waler 2010 for optional value bounds (cited from knowledge, open before citing); [C] public cases fit the constraint shapes: crAPI Challenge 8 (refund without return: `allowed_from`), Juice Shop "Deluxe Fraud" (skip payment: `precedes`), crAPI Challenge 13 (coupon already claimed: `single_use`), crAPI Challenge 9 and Juice Shop "Payback Time" (value bounds); [C] crAPI completes returns outside the API (QR code at a USPS store), so the edge into `returned` never shows in traffic, and Juice Shop "Expired Coupon" is date-dependent: mining can be incomplete or wrong; [A] state-variable naming and the ≤ 12-value threshold are based on the assumption that lifecycle fields are conventionally named and small. F1/F4 strong tier → `violation`: [P] Atlidakis et al. 2020; [C] crAPI's shared product list and VAmPI's public book list keep the implicit-allowance check mandatory (and field-aware, DR39); [A] based on the assumption that a resource created by one session and absent from public or anonymous lists is private. Cost of reversing: low.
---

## 7. Revision history

| Version | Change |
|---|---|
| v0.1 | initial architecture (modules, engine, store, writer, config, DR1–DR13) |
| v0.2 | RunTrace reclassified as lab tooling; module map and contracts for `inventory`, `ingest`, analyzer, `model`, `client`; skeleton pipeline; DR14–DR16 |
| v0.3 | merged into two documents; D-A resolved (DR13 reaffirmed); DR17 added (mitmproxy lab-only); gateway rules updated (no header approval); recorder requirements, planning and consolidated open questions added |
| v0.4 | open questions Q-1 to Q-12, Q-14 resolved; DR18 to DR22 added; egress guard, dependency tiers, classification procedure, evidence levels, secondary findings and calibration proposal added; DB adapter dropped; workflow.md amendments listed |
| v0.5 | files renamed to `Architecture.md` and `architecture_indepth.md`; decisions, problems and open questions moved to `decisions.md`; Q-13, Q-15, Q-17, Q-18, Q-19 resolved; DR23 added; DR21 changed to a tag overlay; known-problems register added; stale default-allow and redaction-stub notes retracted |
| v0.6 | calibration stage removed (DR24); stages renumbered S1 to S9; Q-9 updated; workflow.md amendment added |
| v0.7 | trim candidates adopted (DR25 to DR29); crawler kept; flow enumeration reopened (Q-26); Q-27, Q-28 added; PR-17 added |

| v0.8 | crawler redesigned as a producer through `client` with a config flag (DR23, Q-28); hybrid flows (DR30, Q-26); `wrong_401` kept (Q-27); Q-29 spike added |
| v0.9 | inventory expanded (DR31); Q-20, Q-21, Q-22, Q-24 closed; Q-16 and Q-29 moved to deferred; Q-23 is the only open question |
| v0.10 | status.md reconciled: batch 2 and DR23 tests verified; module statuses and cut line reflected; Q-30 and PR-18 to PR-21 added |
| v0.11 | DR23 redirect amendment approved with conditions (Q-30); Q-31 added; safety-path dispatch spec drafted |
| v0.13 | owner rulings: DR11 restoration as optional cleanup (module impact table), DR36 `lint_against`, DR23 host-only crawler scope, DR37 unsafe-method guard (proposed); Q-23, Q-38, Q-40, Q-41 resolved; Q-39 proposal; PR-1, PR-6, PR-17 closed after the src audit; PR-25 added |
| v0.14 | owner rulings 2026-12-14: public apps (crAPI, VAmPI, Juice Shop) replace lab apps as case examples; DR11 re-ruled reserved for Phase 2 (no reset assumed); DR37 accepted; Q-39 accepted; DR38 HAR seeds the crawler (stage S1b after ingest); DR39 public projection proposed; Q-42 opened; PR-26 added |
| v0.15 | Q-31 accepted; Q-42 direction accepted (sign-up is a create) with a proposed template and cut-off; DR39 clarified as observation-based and assumption-labelled |
| v0.16 | DR39 accepted; DR40 crawler reachability proposed |
| v0.17 | Q-42 accepted; DR40 accepted as an opt-in fallback (`crawler.api_permission_discovery`, default false) |
| v0.18 | consistency pass before commit: deferred and dropped modules trimmed from the other documents and recorded in §1.1; DR11 module list moved here from Architecture §4.1 |
| v0.19 | Q-43 (expectation tags) and Q-44 (`seed`, `action_id`) accepted |
| v0.20 | DR41 output contracts frozen at 1.0.0 in `docs/Contracts/`; Q-45 to Q-50 accepted (result unit, safe judgements, join keys, `model_vN` conditional, contract location and ownership, export layout) |
| v0.21 | Q-51 (redaction: keyed hash only where a comparison consumer exists), Q-52 (non-HAR importers deleted), Q-53 (S2 reads crawler events for discovery only) accepted after the 2026-12-14 src re-audit |
| v0.22 | DR42 Phase 2 AI assistance proposed (A1 inventory adapter, A5 planner/ranker) with `phase2_ai_proposal.md`; §1.1 rows updated |
| v0.23 | DR43 orchestrator run control proposed (stage interface with `NotImplementedError` stubs, single kill-switch and AIMD throttle state, push signals, Retry-After override); Q-54 to Q-60 opened; PR-4 linked to DR43 |
| v0.24 | DR43 accepted with owner rulings Q-54 to Q-60 (control.jsonl, `run` 1.1.0, 429 throttle and one re-send, 502/503 stop, 504 throttle, latency TODO, configurable floor and maximum, writer failure aborts); signals sent from `client`'s response path (DR3 kept) |
| v0.25 | Q-56 confirmed: the first 429 attempt is kept unjudged, the re-sent step judged, a second 429 → `needs_review`; "429 means not processed" recorded as an assumption; contracts 1.1.0 applied (`control_summary.resent_steps`, README §7.1) |
| v0.12 | families.yaml frozen as base (DR32); S6 oracle-input assembly (DR33), response-class × evidence-level rule (DR34), mined F5 constraints (DR35); DR30 and DR31 amended; Q-32 to Q-37 resolved, Q-38 and Q-39 opened; PR-9, PR-10, PR-16 closed; PR-22 to PR-24 added; workflow.md v0.2; evidence labels introduced |