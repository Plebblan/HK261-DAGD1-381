# Architecture: Overall Structure (v0.16)

Living document. It states the current design only. Module internals and planning are in `architecture_indepth.md`; decisions, problems and open questions are in `decisions.md`; workflow semantics (stages, oracle inputs, oracle rules, evidence) are in `workflow.md`. `docs/Taxonomy/families.yaml` is frozen and is the base: the architecture conforms to it, not the other way round (DR32).

Tags: **[CORE]** needed for the Phase 1 deliverable · **[OPTIONAL]** if time allows. Deferred and dropped modules are recorded only in `decisions.md` §1.1.
Status values: **done** · **scaffold** (stub exists) · **next** · **later** · **pending** (supervisor decision).

---

## 1. The system on one page

**Purpose.** Test a Web/API target for authorization and business-logic flaws (F1 BOLA, F2 BFLA, F3 BOPLA, F4 tenant isolation, F5 bounded workflow abuse) with replayable, effect-based evidence, inside an authorized lab.

**Inputs (the only three).**
1. OpenAPI specification(s)
2. Passive HTTP traffic captures (HAR)
3. Inventory data, where available (hosts for HAR attribution and login, never scope; actors and their sessions, credential sources, and optional business-logic hints: object bindings, role-to-operation lists, field policy, safe-status overrides, partial state rules; tester-authored YAML)

Everything else (ownership, roles, state rules, dependencies, field sensitivity) is inferred or discovered by the system and carried as `inferred` until probed or confirmed by a human. HAR is a discovery and seed input only; it never defines what is allowed (D8, workflow principle 8).

**Outputs.** Findings (`violation | safe | needs_review`) with redacted request/response evidence, before/after state, and a replay script; a frozen, versioned model; a review queue; HAR/JSONL exports.

---

## 2. System boundary

```
 LAB / EVALUATION SIDE (not the tool)               SYSTEM (the tool)
 ┌───────────────────────────────┐                 ┌──────────────────────────────────────────┐
 │ cyber-range apps + reset      │                 │ inputs:  openapi  *.har  inventory       │
 │ RunTrace + mitmproxy recorder │── clean HAR ───▶│ ingest ─▶ analyzer ─▶ model (freeze)     │
 │   (stand-in for human/browser │                 │ planting ─▶ inference ─▶ probes ─▶ oracle│
 │    capture on apps w/o UI)    │                 │ gateway client ─▶ target (own traffic)   │
 │ sidecar + ground truth        │                 │ store ─▶ findings / needs_review queue   │
 │ evaluator (joins GT AFTER)    │◀─ findings/HAR ─│                                          │
 └───────────────────────────────┘                 └──────────────────────────────────────────┘
        never imported by src/                      never reads lab policy or ground truth
```

Boundary rules:
- `src/` never imports `lab-apps/` or `eval/`. Enforced by `tests/test_boundaries.py`.
- Lab labels (case IDs, expected outcomes, workflow/step labels) never enter a request, a HAR, or a system artifact. The evaluator joins them after execution.
- RunTrace and its recorder are lab tooling. Their traffic enters the system only as imported HAR.

An owner-assisted, incremental API domain map is described in [`api-domain-mapping.md`](../api-domain-mapping.md). It accepts concrete API examples grouped by an owner-provided `domain_key` and reports ranked, reviewable field correlations. Planting may use a response-to-request-body candidate only when imported traffic from the same actor confirms the exact value flow; these bindings are recorded in recipe provenance and do not feed the frozen model.

---

## 3. Layers

Dependencies point downward only. Stages communicate through the store and run-folder files, never by calling each other.

| Layer | Responsibility | Modules |
|---|---|---|
| **L7 Orchestration** | run lifecycle, stage sequencing, review and control surface | `pipeline`, `cli`, `control` |
| **L6 Judgement** | decide violation / safe / needs_review from evidence and the frozen model | `oracle`, findings |
| **L5 Testing** | produce valid state and targeted probes | `planting`, `inference`, `probes` |
| **L4 Model** | versioned, immutable representation the oracle reads | `model` |
| **L3 Safety and transport** | decide which requests may leave, and send them | `allowlist`, `gateway` (engine), `proxy/normalizer`, `client` (+ `egress_guard`), `session` |
| **L2 Understanding** | turn the three inputs into typed structure | `spec` (loader, analyzer), `ingest`, `inventory` |
| **L1 Persistence** | durable, append-only evidence | `store` (+ `StoreWriter`) |
| **L0 Common** | dependency-free shared utilities | `common` |
| **Lab side** | capture stand-in, labels, scoring | `lab/runtrace` (+ recorder), `lab/sidecar`, `eval/` |

---

## 4. Module map

| # | Module | Role | Depends on | Tag | Status |
|---|---|---|---|---|---|
| 1 | `common` | types, hashing, redaction, ids, config, logging | none | CORE | done |
| 2 | `store` | SQLite events, models, findings; durable writer | 1 | CORE | done |
| 3 | `spec/loader` | OpenAPI → normalized operations | 1 | CORE | done |
| 4 | `allowlist` | generate per-target allowlist from the spec and `config.yaml`: in-scope hosts and ports, documented operations (method + route), undocumented policy; nothing about whether to send (DR44) | 3 | CORE | done (destructiveness field to drop, PR-27) |
| 5 | `gateway` | pure scope gateway: `decide()` checks that a request is in scope (host and port; method and path in the allowlist) and nothing else. Whether to send (learned or producer tags, fixed per-stage sets): the stage's send policy; kill switch, rate, caps, dry-run and audit: `client` and run control (DR44, amended 2026-12-16) | 1, 4 | CORE | done (fail-closed); kill-switch and dry-run checks to move out (PR-27) |
| 6 | `proxy/normalizer` | raw request → canonical `GatewayRequest` + hashes | 1 | CORE | done |
| 7 | `client` + `egress_guard` | only HTTP client of the system (admission, write-ahead, response commit) plus a process-level runtime guard that denies any other socket or subprocess | 2, 5, 6 | CORE | next |
| 7b | `session` | login from the inventory `auth` block, token injection and refresh, liveness by identity read, ready check; tokens in memory only (DR47; in-depth §5.5) | 6, 7, 8 | CORE | next |
| 8 | `inventory` | actors, sessions, hosts, credential sources, token→actor map, optional business-logic hints (bindings, role operations, field policy, safe-status overrides, state rules) | 1 | CORE | done (DR31 delta pending) |
| 9 | `ingest` | HAR → events `origin=import`; crawler seed list `crawl_seeds.json` (DR38) | 2, 6, 8 | CORE | next |
| 10 | `spec/analyzer` | operation classes, field classes, dependency graph, observed flows and on-demand prefix chains, resource map `resources.json` (types, operation kinds, snapshot pairs, identity read; DR46) | 3, 9 | CORE | next |
| 11 | `model` | S6 assembly of the oracle inputs (`actors`, `resources`, `access_policy`, `allowed_field_set`, `state_model` with constraints mined from HAR object traces and confirmed in S5), type-level only; inventory always wins; review queue entries; `model_v1.json` + hash row (DR33, DR49; in-depth §9) | 2, 10 | CORE | stretch |
| 12a | `synth` | shared request synthesis for S4, S5, S7: body and parameter fill, nonexistent ids in the observed format (library, not a stage; DR46, Q-75) | 10 | CORE | next (pure) |
| 12 | `planting` | S4: creatable types from analyzer flows and HAR create templates; ≥ 2 objects from ≥ 2 sessions per actor; binding observations, tenant-requirement check, create recipes per type, `unplanted` report (in-depth §10.1) | 7, 10 | CORE | stretch; pure parts can start now |
| 13 | `inference` | S5: GET-first volatility masks, list projections, footprints (object GET + collection endpoint) on sacrificial objects, normalized hashing + flat path diff, tag table → `tags.json`, state observations (in-depth §10.2); send policy (`send_policy.py`: effective tag and per-stage approval, DR44) | 7, 12 | CORE | send policy done; rest after cut line |
| 14 | `probes` | S7: intents from `model_vN`, deterministic plan and budget, expectation lint, sequences of `prefix → baseline → readback → attack → readback → nonexistent_id`, F1–F5 templates, run-scoped object registry (in-depth §10.3) | 11, 12, 13 | CORE | minimum: F1 and F2 templates (Phase 1 baselines); full templates after cut line |
| 15 | `oracle` | S8, traffic-free and re-runnable: judgeable filter, sequence context, D7 family, expectation lookup, effect evidence (E3–E0), verdict, secondary classes, Finding per contract (in-depth §10.4; DR34) | 11, 14 (reads its outputs only) | CORE | pure parts can start now against fixtures |
| 16 | `pipeline` + `cli` | stage registry (one interface; unbuilt stages raise `NotImplementedError` and end the run `aborted`), runner, run lifecycle, **run control**: the single kill-switch and AIMD throttle state, written only here, fed by signals other modules push (DR43); **entry point** `python -m src run --config FILE --openapi FILE --har FILE… --inventory FILE` (also `hk261`): runs all stages from the start; the first unbuilt stage raises `NotImplementedError`, the run stops (exit 4) with earlier results already in the run folder (in-depth §11.3) | all | CORE | runner and run control done; entry point next (can be built now) |
| 17 | `control` | file-based review queue and kill-switch control file (no web UI in Phase 1); the kill file and SIGINT/SIGTERM become a `stop` signal pushed to the run control (DR43) | 2, 5 | CORE | later |
| 19 | `capture` (crawler, field-access) | optional crawl stage S1b, after ingest; start pages seeded from imported HAR page loads with guards (DR38); optional permission discovery for non-exhaustive inventories (`api_permission_discovery`, DR40); every browser request is fulfilled through `client` with the host-only `scope_only` profile plus the unsafe-method guard; writes `field_access.json` directly (not via ingest); runs only when `crawler.enabled` (DR23, DR37) | 7 | OPTIONAL | later |
| L1 | `lab/runtrace` + mitmproxy recorder | HAR emitter for apps without a frontend | lab only | lab | exists, relocate |
| L2 | `lab/sidecar` | run labels for evaluation | lab only | lab | next |
| L3 | `eval/` | join ground truth after run; metrics, coverage; the four evaluation baselines (manual/Burp, role-matrix, random mutation, schema-negative), compared on the same output contracts (Q-96) | lab only | lab | later |

Build order: entry point (16, now) → 8 → 9 → 10 → 7 → L2 → 11 → 12 → 13 → 14 → 15 → 16 (the runner grows as stages land). The traffic-free parts of 12 to 15 can be built in parallel against fixtures (in-depth §15.1). Details and planning: `architecture_indepth.md` §15. Delivery is best effort on the full pipeline; the Phase 1 cut line in §15.2 is a fallback only (owner ruling, 2026-12-13).

---

## 5. Pipeline overview

```
 openapi ──┐
 *.har ────┼─▶ S1 ingest + inventory ─▶ S1b crawl (optional, HAR page seeds) ─▶ S2 analyze (a–d) ─▶ S3 build allowlist
 inventory ┘                                                                                          │
                                                                    ▼
 S4 plant ─▶ S5 infer ─▶ S6 assemble oracle inputs + freeze model_vN ─▶ S7 probe ─▶ S8 oracle ─▶ S9 report
  (traffic)   (traffic)    (no traffic; immutable)                          (traffic)    (no traffic)

 LAB / EVAL: join sidecar + ground truth after S9 → coverage, precision / recall / FPR
```

| Stage | Needs traffic | Gate |
|---|---|---|
| S1b crawl (optional, runs after S1, `crawler.enabled`) | yes, via `client` (host-only `scope_only` profile) | kill switch, crawler budgets, host and port scope; unsafe methods: separate budget and destructive-token block (DR37); HAR seeds are GET page loads only, in scope, without HAR credentials, one-time-token or destructive-token URLs (DR38) |
| S1 ingest, S2 analyze, S3 allowlist | no | deterministic, hash recorded |
| S4 plant, S5 infer, S7 probe | yes, via `client` only | send policy before `client` (effective tag in the stage's fixed set; GETs without an object target per Q-77; DR44); gateway: scope and allowlist only; `client`: request cap, kill switch, dry run, audit; egress guard; isolation mode (`fresh_objects` or `read_only`; no reset assumed); S7 also runs the `lint_against` expectation check (DR36) |
| S6 assemble + freeze, S8 oracle, S9 report | no | S6 writes mined constraints and inferred bindings to the review queue; the oracle reads only the frozen model, the object registry and `forwarded` events |

---

## 6. Cross-cutting invariants

1. **Two kinds of state machine, never mixed.** Ground-truth model lives with the lab and only scores results; the inferred model is built by the tool and carries provenance and status.
2. **Observed is not normative.** An observation may propose a rule; promotion needs probe evidence or human confirmation.
3. **Build phase and probe phase are separate.** The model is frozen before probing; probes never write to it.
4. **A violation needs effect evidence**, not only a status code.
5. **Unknown is not deny.** Missing knowledge yields `needs_review`.
6. **One outbound path.** Every request the system sends passes `normalize → decide → admission → write-ahead → send → response commit` in `client`. No other module imports an HTTP library, and a runtime egress guard denies any connection or subprocess that does not come from an admitted `client` request. The optional crawler is no exception: its browser requests are fulfilled through `client` with the scope-only profile (DR23).
7. **Gateway verdicts are not target verdicts.** The oracle and coverage ignore events whose `gateway_verdict` is not `forwarded`.
8. **Gateway is client-agnostic and checks scope only.** No client-specific headers are parsed; actor comes from the credential via the inventory, operation from the allowlist match. The gateway enforces scope and the allowlist; it does not read destructiveness tags or approvals. Whether an operation may be sent is decided before `client` is called, by the stage's send policy with approval from run configuration (DR44).
9. **Imported traffic is evidence, not forwarded traffic.** It feeds inference and HAR coverage and is excluded from oracle verdicts and the safety KPI.
10. **Redact after hashing.** Raw-body hash is computed before redaction; only redacted content is stored.
11. **Isolation beats ordering.** After any probe with observed effect the affected object is re-planted, never reused (no reset is assumed). Every run records its `isolation_mode`.
12. **Determinism.** Same inputs produce byte-identical analyzer artifacts. Phase 1 test generation is template mutation, not fuzzing or ML.
13. **Safety fails closed.** If the audit record cannot be committed, the request is not sent.
14. **Runtime egress guard.** A process-level guard is installed before any stage runs; traffic stages refuse to start without it. Any egress outside an admitted request aborts the run.
15. **Every verdict carries an evidence level** (E3 readback, E2 indirect, E1 response-only, E0 status-only). E0 is never a violation; 401/403/404 are safe at any level unless a readback shows a change (DR34). Precision and recall are reported per level and per expectation tag.
16. **Unknown operations are classified on sacrificial objects**, ordered after creates, and never on seed objects or the actor's own credentials. No reset switch is assumed (DR11).
17. **Serial execution.** One request in flight per run; shared state is never mutated concurrently.
18. **families.yaml governs.** Verdict vocabulary, family choice (D7), safe outcomes (D3, D6), field sources (D8) and evidence fields come from the frozen taxonomy (DR32).
19. **Every oracle input has a producer and a provenance.** S6 builds `access_policy`, `allowed_field_set` and `state_model`; each element records source and status; declared beats inferred; an inferred permission is never a deny; mined F5 constraints yield `needs_review` until a human confirms them (DR33, DR35).
20. **The model holds types, not instances.** Objects created during probing live in the run-scoped object registry (evidence).
21. **Evidence-backed design.** Every decision names its support: research paper, specification, case example, or a labelled assumption (`workflow.md` legend).
22. **No reset is assumed.** The system works on a target that cannot be restored; tool-created objects are left behind, tagged (DR11).
23. **HAR seeds, never rules.** Imported HAR may seed planting (create templates) and the crawler (page loads); it is never a source of the allowed field set, ownership, permissions or transitions (D8, DR38).
24. **One run-control state.** The orchestrator owns one state (`normal`, `throttled`, `stopped`, plus a Retry-After hold). Modules push signals; only the orchestrator changes the state; `stopped` latches; the rate goes down on any signal and up only after a quiet period (AIMD); `client` reads the state before every send; every change is logged (DR43).

---

## 7. Data contracts (names only; fields in doc 2)

| Contract | Produced by | Consumed by |
|---|---|---|
| `GatewayRequest`, `Verdict` | normalizer, `decide()` | `client`, store |
| `Event` (request side) + `EventResponse` (response side) | `client`, `ingest` | oracle, coverage, export |
| `Inventory` | `inventory` | `ingest`, `client`, `planting`, `model` |
| `crawl_seeds.json` (per actor page loads from HAR) | `ingest` | `capture` (crawler) |
| `operations`, `fields`, `deps`, `flows`, `resources`, `traces` | `spec/analyzer` | `model`, `planting`, `inference`, `probes` |
| `resource_feedback.jsonl` (internal 0.x) | `planting`, `inference` | `model` (S6 merges it into `model_vN.resources`, Q-72) |
| `planted.jsonl`, `recipes.json`, `unplanted.json`, `dep_feedback.jsonl` (internal 0.x) | `planting` (S4) | `inference`, `model`, `probes` |
| `tags.json`, `volatile_masks.json`, `footprints.jsonl`, `state_observations.jsonl`, `projections.jsonl` (internal 0.x) | `inference` (S5) | send policy, `model`, `probes`, `oracle` (masks) |
| `model_vN` (immutable; `actors`, `resources`, `access_policy`, `allowed_field_set`, `state_model`, `conflicts`) | `model` (S6) | `oracle`, `probes` |
| object registry (run-scoped, `registry.jsonl`), `sequences.jsonl` | `probes` | `oracle` |
| review queue (`review_queue.json`, Q-95) | `model` (S6), `oracle` | `control`, the tester (applying rulings automatically is pending, Q-92) |
| `Finding` (producers in doc 2 §10.4; evaluator form frozen as `finding` 1.0.0 in `docs/Contracts/`, DR41) | `oracle` | report, review queue, evaluator |
| `run.json` RunManifest, `events.jsonl`, `findings.jsonl` (frozen 1.0.0, `docs/Contracts/`, DR41) | `pipeline`, `store` export | evaluator |
| `allowlist.generated.json` | `allowlist` | `gateway` |
| lab `sidecar` + ground truth | lab | `eval/` only |

---

## 8. Repository layout

```
repo/
├── README.md  pyproject.toml  .gitignore            # runs/, .env, config/*/certs/*.key, *.db
├── config/<target>/  config.yaml (central configuration; the gateway reads only its scope keys)  inventory.yaml  certs/lab-upstream.pem
├── src/                      # the tool; never imports lab-apps/ or eval/
│   ├── cli.py  __main__.py                      # entry point: hk261 / python -m src (in-depth §11.3)
│   ├── pipeline/   context.py  runner.py  stages.py  run_control.py   # run_control: kill switch + AIMD (DR43)
│   ├── common/     types.py  config.py  hashing.py  redaction.py  ids.py  logging.py  control.py   # ControlPort protocol (DR43)
│   ├── store/      models.py  store.py  writer.py  schema.sql  export.py
│   ├── spec/       loader.py   analyzer/ (classify, fields, deps, flows)
│   ├── allowlist/  builder.py
│   ├── gateway/    engine.py  rules.py                # scope check only (DR44); budgets, audit, kill switch move to client/ (PR-27)
│   ├── proxy/      normalizer.py                    # canonicalization only; no transport
│   ├── client/     gateway_client.py  egress_guard.py  budgets.py  audit.py  kill_switch.py   # the only HTTP client; runtime egress guard; caps, audit and kill-switch read (PR-27)
│   ├── session/    session.py                     # login, inject, refresh, liveness (DR47)
│   ├── inventory/  loader.py
│   ├── ingest/     base.py  har.py
│   ├── model/
│   ├── synth/      body.py  params.py  ids.py                       # shared request synthesis (DR46, Q-75)
│   ├── planting/   planner.py  planter.py  stage.py                 # S4 (in-depth §10.1)
│   ├── probes/     planner.py  templates.py  lint.py  runner.py  registry.py  stage.py   # S7 (§10.3)
│   ├── oracle/     select.py  context.py  d7.py  expectation.py  effect.py  combine.py  secondary.py  finding.py  stage.py   # S8 (§10.4)
│   ├── inference/  send_policy.py  volatility.py  footprints.py  classifier.py  tagging.py  visibility.py  stage.py   # S5 (§10.2); send policy asked before client (DR44)
│   ├── capture/    unsafe_guard.py                  # optional crawler; DR37 guard applied before client (DR44)
│   ├── control/    kill_file.py                     # kill-switch file and signals → stop (DR29, DR43)
├── eval/           join_ground_truth.py  metrics.py # reads ground truth AFTER runs
├── lab-apps/
│   ├── custom/ ...                                  # target apps
│   └── tools/recorder/  recorder addon, RunTrace, sidecar writer   # lab-only mitmproxy
├── tests/          test_boundaries.py  store/ common/ allowlist/ gateway/ client/ ingest/ spec/ pipeline/ inference/ capture/
├── runs/<target>/  store.db  logs/  <run_id>/ {run.json, config.snapshot.yaml,
│                   allowlist.generated.json, artifacts/, exports/}
├── scripts/
└── docs/           Architecture.md  architecture_indepth.md  decisions.md  workflow.md  ...
```

---

## 9. Decisions, problems and open questions

Tracked in `decisions.md`: the decision log (DR1 to DR50; Phase 2 AI proposal in `phase2_ai_proposal.md`), resolved and open questions, the known-problems register, pending amendments to other documents, the rationale for each decision, and the revision history. This document states only the outcome.
