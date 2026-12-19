# Output Contracts 1.x: what the tool hands to evaluation

**Status: FROZEN 1.2.1** (1.0.0 accepted by the owner, Joichiro, 2026-12-14, decision DR41; 1.1.0 is a MINOR release accepted 2026-12-15, DR43 / Q-55, Q-56, in `docs/Workflows/decisions.md`; 1.1.1 is a PATCH accepted 2026-12-16 that makes the schemas accept every 1.x version, §9.2; 1.2.0 is a MINOR accepted 2026-12-16 that adds `review_reason: no_observable`, Q-69; 1.2.1 is a PATCH accepted 2026-12-19 that lets build-phase events carry a null `step_role` and `valid_request`, Q-66). In force (bundle 1.2.1): `run` 1.1.1, `vocab` 1.2.0, `event` 1.0.2, `finding` 1.0.1. File names carry no version: each file states its own version inside it (§9.1). The exact 1.0.0 files are kept at the git tag `contracts-1.0.0` and in its release archive; a 1.0.0 consumer reads every 1.1.0 file (§9).
**Audience:** whoever builds evaluation metrics on top of the tool's output. You should be able to read this file without the rest of the repository; where a rule comes from another document, the reference is given only so you can check it, not because you need to read it.

Files in this folder:

| File | Content |
|---|---|
| `README.md` (this file) | the four frozen contracts, their semantics, the export layout, the versioning rules, and what is *not* frozen |
| `vocab.yaml` | the vocabularies (closed and open) as one machine-readable list; version in its `schema_version` key (now 1.1.0) |
| `run.schema.json` | JSON Schema (draft 2020-12) for `run.json` (§4); version in its `$id` (now 1.1.1) |
| `event.schema.json` | JSON Schema for one line of `events.jsonl` (§5); version in its `$id` (now 1.0.2) |
| `finding.schema.json` | JSON Schema for one line of `findings.jsonl` (§6), version in its `$id` (now 1.0.1), including the per-family evidence blocks and the cross-field rules of §2 and §7 |
| `examples/findings.example.jsonl` | 21 example Findings: every family (F3 as R and W) × every verdict, plus one secondary of each class; all validate |
| `examples/run.aborted.example.json` | a 1.1.1 `run.json` of a run stopped by the run control (`abort`, `control_summary`) |
| `examples/events.example.jsonl`, `examples/run.example.json` | one F1 probe sequence (prefix, baseline, attack, nonexistent-id), one imported event, one gateway-blocked attack; a matching `run.json` |
| `CHANGELOG.md` | every change to any contract, with its version bump |
| `INVENTORY.md`, `inventory.schema.json`, `examples/inventory.*.example.yaml` | **input** contract for `inventory.yaml` (what the tool reads, not what it hands to evaluation); **DRAFT 1.0.0**, pending owner inspection |

The schemas and examples are generated from this file and checked against `families.yaml` (closed families, secondary classes and `evidence_required` keys). If a schema and this file disagree, this file wins and the schema is the bug. The examples are non-normative: values are illustrative, and operation names imitate crAPI, VAmPI and a multi-tenant ticket app. Where this file and `docs/Taxonomy/families.yaml` disagree, `families.yaml` wins and this file is the bug.

---

## 1. The system in one paragraph

The tool tests a web/API application, which you are authorized to test, for **authorization and business-logic flaws**. Its inputs are an OpenAPI document, HAR traffic captures and an optional `inventory.yaml` describing actors (users with role and tenant) and, optionally, business rules. It builds a model of who may do what, then runs **probe sequences**: each sequence creates its own fresh objects, takes an *owner baseline* (the legitimate request), then sends *attack* requests (the same operation as another actor, with one extra property, out of order, and so on), and reads state back. An **oracle** then judges each attack request. The tool never reads ground truth; you join its output to ground truth after the run.

## 2. Vocabulary you need

### 2.1 Families (what kind of flaw), from `families.yaml` (frozen)

| Family | Name | OWASP API 2023 | Boundary crossed |
|---|---|---|---|
| F1 | BOLA / IDOR | API1 | operation permitted, but **this object** is not (same tenant) |
| F2 | BFLA | API5 | **operation** not permitted for the actor's role/tenant/anonymous context (takes precedence over every other family) |
| F3 | BOPLA | API3 | operation and object permitted, but a **property** is not. Subtype `R` = excessive data exposure (reads), `W` = mass assignment (writes) |
| F4 | Tenant isolation breakage | (none; BOLA across tenants) | object of **another tenant**; both tenants must be known; anonymous is never F4 |
| F5 | Bounded workflow abuse | API6 (state part only) | transition **not allowed from the object's current state** (skip a step, repeat a single-use action, reverse a final state). Rate, volume and automation abuse are out of scope |

Exactly one primary family per finding; other applicable families go in `secondary_families`. Out of scope entirely: broken authentication (OTP brute force, JWT forgery, login bypass), injection, SSRF, rate limiting.

### 2.2 Verdicts (`families.yaml` D6)

| Verdict | Meaning |
|---|---|
| `violation` | the request crossed a boundary **and** there is effect evidence: target data or a disallowed field in the response (reads), or an observed state change (writes, deletes, transitions). A status code alone is never enough |
| `safe` | denied (401/403/404, or a declared override), or a 2xx with no effect confirmed by a readback |
| `needs_review` | no expectation to compare against, or the evidence is too weak to decide. **Unknown is never treated as deny.** `review_reason` says why |

401, 403 and 404 are equivalent safe outcomes; their differences are reported only as secondary classes.

### 2.3 Evidence levels

| Level | Evidence | Can it give `violation`? |
|---|---|---|
| E3 | readback of the object itself shows the effect or its absence | yes |
| E2 | a related read (collection, count) reflects the change or its absence | yes |
| E1 | response only (compared with the owner baseline of the same sequence) | reads only; writes at E1 with 2xx → `needs_review` |
| E0 | status only | **never** |

### 2.4 Expectation strength (`expectation.tag`)

| Tag | Where the expectation came from | Verdict when effect is seen |
|---|---|---|
| `declared` | inventory, human review, or an OpenAPI fact the taxonomy allows | `violation` |
| `inferred_strong` | strong inferred type rule (object created in the sequence by its owner; type is user- or tenant-bound) | `violation` |
| `mined` | any weaker inferred rule (mined F5 constraint, weak ownership rule) | `needs_review`, reason `likely_violation` |
| `unknown` | nothing to compare against | `needs_review` |

`expectation.source` says *where from* (`inventory`, `openapi`, `crawler`, `inferred_har`, `inferred_runtime`, `human_review`); `expectation.tag` says *how strong*.

### 2.5 Secondary classes

Reported as separate records (`finding_class: secondary`) that copy the verdict, family, target and evidence of their primary and add `secondary_class`; they are outside primary precision and recall unless your ground truth labels them: `ineffective_attempt` (2xx with no effect), `existence_leakage` (deny for an existing object distinguishable from the response for a nonexistent one, same actor), `wrong_401` (authenticated actor gets 401 where 403/404 is expected).

---

## 3. What you receive (export layout)

One folder per run: `runs/<target>/<run_id>/exports/`

| File | Contract | Frozen? |
|---|---|---|
| `run.json` | `RunManifest` (§4) | **yes, 1.x (now 1.1.1)** |
| `events.jsonl` | one `Event` per line (§5): every system probe event, plus every event that got no verdict | **yes, 1.x (now 1.0.2)** |
| `findings.jsonl` | one `Finding` per line (§6), primary and secondary | **yes, 1.x (now 1.0.1)** |
| `registry.jsonl` | object registry, one created object per line | no, provisional 0.x (§8) |
| `findings.sarif` | optional SARIF 2.1.0 rendering of the findings | no, derived and optional (§8) |
| `control.jsonl` | run-control changes (kill switch and throttle), one per line (DR43) | no, provisional 0.x (§8) |

All files are UTF-8; every JSON object carries `schema` and `schema_version`. Timestamps are ISO 8601 UTC. Request and response bodies are **redacted** (credentials, tokens, cookies); hashes are computed *before* redaction.

---

## 4. `RunManifest` (`run.json`), schema `run` 1.x

| Field | Type | Meaning |
|---|---|---|
| `schema`, `schema_version` | `"run"`, any `"1.y.z"` (store emits 1.1.1) | |
| `run_id` | string | unique per run |
| `target` | string | target label (e.g. `crapi`, `vampi`) |
| `started_at`, `finished_at` | timestamp | |
| `status` | `ok` \| `degraded` \| `aborted` | `degraded`: the evidence writer was throttled or failed closed at some point; check `queue_stats`. `aborted`: the run was stopped; see `abort`. A run only slowed by the target's rate limiting stays `ok` |
| `seed_id` | string | id of the target's start state the run began from (e.g. a seeded-database label; when none is configured, `unlabeled-<run start, ISO 8601 UTC>`). Every Finding copies it as `seed`. Not a random seed: the tool is deterministic |
| `isolation_mode` | `fresh_objects` \| `read_only` | `read_only`: writes are not probed for effect and go to `needs_review` |
| `policy_source` | `inferred` \| `hybrid` | `hybrid` = the inventory had business-rule hints. **Report the two separately** |
| `crawler` | `{enabled: bool, api_permission_discovery: bool}` | the second switch adds crawler-derived "allowed" permissions; runs with different values are not directly comparable |
| `hashes` | `{config, allowlist, tags, inventory, hints, families_yaml}` | strings; same hashes + same `seed_id` ⇒ same inputs |
| `model_version` | string | the frozen model the probes and oracle used |
| `contracts` | `{bundle, run, event, finding, vocab, registry, model, families_schema}` | versions in force for this run; `bundle` is the version of this document |
| `counts` | object, below | denominators; nothing is dropped silently |
| `queue_stats` | object | writer health (not needed for metrics) |
| `abort` (1.1.0, optional) | `{reason, stage, at, control_seq}` \| null | required when `status = aborted` and `schema_version` ≥ 1.1.0: `reason` from the open vocabulary `abort_reason` (`kill_switch`, `stage_not_implemented`, `stage_error`, `egress_violation`, `target_server_error`, `target_unresponsive`, `retry_after_exceeds_cap`, `writer_unhealthy`); `stage` that was running; `control_seq` points into `control.jsonl` |
| `control_summary` (1.1.0, optional) | `{decreases, holds, seconds_throttled, min_rate, final_level, resent_steps}` | how much the run was throttled; `resent_steps` = steps re-sent after a 429 (their first attempts are unjudged, §7.1). Rate-limited attack steps are re-sent once; a repeated 429 gives `needs_review` with `review_reason: throttled_response` (§6) |

`counts`:

| Key | Meaning |
|---|---|
| `events_by_origin` `{system, crawler, import}` | all events stored in the run |
| `forwarded`, `blocked`, `dry_run` | gateway outcome of system and crawler requests; `blocked` and `dry_run` never reached the target |
| `no_verdict` `{not_forwarded, incomplete, actor_unavailable, invalid_request}` | judged-eligible steps that got no verdict, by reason (§7) |
| `judged` `{violation, safe, needs_review}` | primary findings by verdict |
| `expectation_missing_by_oracle` `{differential_authorization, property_policy_diff, state_invariant}` | probes sent although the model had no expectation for them (their verdict is fixed to `needs_review`) |
| `skipped_by_config`, `unplanted_operations` | operations the run could not or was not allowed to test (coverage gaps) |

---

## 5. `Event`, schema `event` 1.x

One HTTP request/response pair the tool stored. The frozen fields are below; anything else appears under `metadata` and may change.

| Field | Type | Meaning |
|---|---|---|
| `schema`, `schema_version` | `"event"`, any `"1.y.z"` (store emits 1.0.2) | |
| `event_id`, `run_id` | string | `event_id` unique within the run |
| `ts` | timestamp | |
| `origin` | `system` \| `crawler` \| `import` | only `system` events are ever judged |
| `sequence_id`, `step_idx` | string, int \| null | position in a sequence (zero-based): a probe sequence (`s-<n>`) or a build-phase sequence of planting or classification (`b-<stage>-<n>`); null for imports and crawler |
| `action_id` | string \| null | `<sequence_id>:<step_idx>`; identical across replays of the same sequence |
| `step_role` | `prefix` \| `baseline` \| `attack` \| `readback` \| `nonexistent_id` \| null | what the step is for inside its sequence; null for imports, crawler and build-phase steps; **only `attack` steps are judged** (§7) |
| `probe_template` | string \| null | template key `<family>.<template>` that produced the sequence (open vocabulary) |
| `actor`, `session_id` | string | inventory actor label (or a throwaway sign-up label, see `Finding.target.test_actor_kind`) |
| `operation_id` | string \| null | null = undocumented operation |
| `method`, `host`, `path`, `query` | string | concrete request |
| `route_template` | string \| null | OpenAPI path template, e.g. `/orders/{id}` |
| `gateway_verdict` | `forwarded` \| `blocked` \| `dry_run` \| `imported` | safety-gateway outcome; a gateway block is **never** an application deny |
| `gateway_reason`, `rule_id` | string \| null | why the gateway decided so |
| `status` | int \| null | HTTP status; null if no response |
| `response_complete` | bool | false = the request was sent but no response was recorded (`incomplete`) |
| `valid_request` | bool \| null | for system probe steps: true when the request matches its operation's schema except the template's one deliberate mutation, its prefix producers succeeded, and the baseline of the sequence succeeded where the template has one (owner for F1, F3-W, F4; a permitted actor for F2; none for F3-R and F5). The response never decides validity (a 403 to a valid probe is a valid request). null on import and crawler events |
| `undocumented` | bool | operation not in the OpenAPI document |
| `request_redacted`, `response_redacted` | object | headers and body after redaction |
| `raw_body_hash` | string | SHA-256 of the unredacted body |
| `request_fingerprint` | string | canonical request hash |
| `response_hash` | string | normalized response hash |
| `normalized_hash`, `normalization_version` | string | normalization used for comparisons |
| `before_state_hash`, `after_state_hash` | string \| null | normalized readback hashes around a write |
| `model_version` | string \| null | model in force when the step ran |

Lab-only labels (case ids, expected outcomes) never appear in events.

---

## 6. `Finding`, schema `finding` 1.x

**One Finding per judged event** (an `attack` step that passed the filters in §7), whatever the verdict: `safe` is written too. Secondary classes raised on the same event are separate Findings linked to it.

### 6.1 Fields

| Field | Type | Meaning |
|---|---|---|
| `schema`, `schema_version` | `"finding"`, any `"1.y.z"` (store emits 1.0.1) | |
| `finding_id` | string | deterministic from `(run_id, event_id, finding_class, secondary_class)`: re-judging the same events gives the same ids |
| `finding_class` | `primary` \| `secondary` | |
| `secondary_class` | vocab \| null | set only when `finding_class = secondary` |
| `primary_finding_id` | string \| null | on a secondary: its primary |
| `linked_secondary_findings` | [string] | on a primary: its secondaries |
| `run_id`, `sequence_id`, `event_id`, `action_id`, `timestamp` | | the judged event |
| `seed` | string | = `run.json` `seed_id` |
| `verdict` | `violation` \| `safe` \| `needs_review` | §2.2 |
| `review_reason` | open vocab \| null | required when `verdict = needs_review` |
| `family` | `F1`–`F5` | primary family (§2.1) |
| `subtype` | `R` \| `W` \| null | F3 only |
| `secondary_families` | [family] | |
| `provisional` | bool | the operation permission was unknown, so the family is the probe template's family, not a decided one |
| `tenant_unknown` | bool | an object-access flaw was classified F1 because a tenant was unknown (it might be F4) |
| `expectation` | `{tag, source, status, tier}` | §2.4. `status` ∈ `inferred, probed, human_confirmed, rejected`; `tier` ∈ `strong, medium, weak` or null. The tool never emits `probed` or `medium`; both stay in the 1.x enums so files stay valid |
| `expectation_missing` | bool | the pre-probe check found no expectation; verdict is then `needs_review`, reason `unknown_expectation` |
| `evidence_level` | `E3`–`E0` | §2.3 |
| `target` | object, §6.2 | **join keys** for matching ground truth |
| `fingerprint` | string | advisory grouping key (§7.3) |
| `model_version`, `probe_template`, `isolation_mode` | string | |
| `gateway_verdict` | `forwarded` | always, by construction |
| `contracts_version` | string | = `run.json` `contracts.bundle` |
| `evidence_common` | object, §6.3 | |
| `evidence_family` | object, §6.4 | exactly one block, for `family` (+ `subtype`) |

### 6.2 `target` (join keys)

| Key | Type | Meaning |
|---|---|---|
| `operation_id` | string \| null | |
| `method` | string | |
| `route_template` | string | never a concrete path (objects are fresh per sequence, so concrete ids differ between runs) |
| `resource_type` | string \| null | |
| `test_actor` | string | actor that sent the attack |
| `test_actor_kind` | `inventory` \| `throwaway` | `throwaway` = an identity created by the sign-up mass-assignment probe (`tmp-<run>-<n>`); it is not in the inventory |
| `test_actor_context` | `{role, tenant}` | either may be null |
| `reference_actor` | string \| null | owner whose baseline the attack is compared with |
| `object_ref` | string \| null | run-scoped id of the target object |
| `field` | string \| null | F3: the single property under test |
| `attempted_edge` | `{state_var, from, to}` \| null | F5 |

All keys are always present (null when not applicable), so you can join at whatever granularity your ground truth uses: operation × role × family, or down to field (F3) and edge (F5).

### 6.3 `evidence_common`

| Key | Meaning |
|---|---|
| `request_event` | `event_id` of the judged request; request, response, status and hashes are on that Event |
| `body_diff` | flat path-level diff against the owner baseline (or before/after for writes) |
| `before_after_state` | `{before, after}` as event ids or hashes, or `"n/a"` for reads |

### 6.4 `evidence_family` (keys are exactly `families.yaml` `evidence_required`)

| Family | Keys (event ids unless stated) |
|---|---|
| F1 | `owner_baseline_response`, `test_actor_response`, `object_id_origin` (which earlier response exposed the id), `nonexistent_id_response` |
| F2 | `role_matrix_cell` `{actor_context, operation_id, value, source, status}` (`value` is `deny`, or `unknown` only when the finding is `provisional`), `before_after_state` |
| F3 R | `returned_field_set` [field], `allowed_field_set` [field], `allowed_field_source` (`inventory` \| `crawler` \| `openapi`), `sensitive_pattern_hit` (bool) |
| F3 W | `request_body`, `readback_before`, `readback_after`, `allowed_field_source` |
| F4 | `actor_tenant_id`, `object_tenant_id` (values), `list_contents` (event id or null), `nonexistent_id_response` |
| F5 | `attempted_edge` `{from_state, to_state, actor}`, `violated_invariant` `{constraint_id, kind, status}` or null when no constraint is known, `before_after_state` |

---

## 7. Counting semantics (what exists, not how to score it)

### 7.1 Which events become Findings
An event gets a primary Finding only if **all** hold: `origin = system`; `step_role = attack`; `gateway_verdict = forwarded`; `response_complete = true`; the actor was available; `valid_request = true`. Every other system step is evidence only. Attack steps that fail a filter are counted in `run.json` `counts.no_verdict` by reason; they are never silently dropped.

**1.1.0 addition (DR43, Q-56):** an attack step answered with 429 is re-sent once. The first attempt is kept in `events.jsonl` as evidence with `metadata.resent_as` set to the re-sent event's `event_id`; it gets no Finding and is counted in `run.json` `control_summary.resent_steps`. The re-sent event is judged as usual; if it is answered with 429 again, its Finding is `needs_review` with `review_reason: throttled_response`.

### 7.2 Unit
The unit is the **judged event**, not the flaw. Several Findings (several sequences, actors or runs) can point at the same underlying flaw; grouping them is the evaluator's job, using its own ground-truth join on `target`.

### 7.3 `fingerprint` is advisory
`fingerprint` = hash of `(family, subtype, operation_id, test_actor_context.role, relation of test actor to object {owner | same_tenant | cross_tenant | anonymous}, field, attempted_edge)`. It is stable across runs and useful for "is this the same suspected flaw as last time", but it is a heuristic and must not replace ground-truth matching.

### 7.4 Things that are never Findings
Owner baselines, prefix steps, readbacks and nonexistent-id requests (evidence steps); imported HAR traffic; crawler traffic; anything the safety gateway blocked or dry-ran.

---

## 8. Not frozen (may change without a major version)

| Item | Status | Why |
|---|---|---|
| Object registry (`registry.jsonl`) | provisional 0.x | not accepted for freezing on 2026-12-14; you can read it, but use `Finding.target` and `evidence_family` for anything you rely on |
| `model_vN` (the tool's inferred policy model) | provisional 0.x | frozen **only if** you need it (e.g. to compare the inferred model with ground truth); ask, and its element record (`value, source, status, support, evidence`) will be frozen as 1.0.0 |
| Review queue | provisional 0.x | internal to the tool |
| `control.jsonl` | provisional 0.x | one line per run-control change (source, signal, old and new level and rate, triggering `event_id`); for explaining a slowed or stopped run, not for metrics (DR43, Q-54) |
| `findings.sarif` | optional derived export | mapping: `violation→fail`, `safe→pass`, `needs_review→review`; family → `ruleId`; extra fields under `properties` |
| `Event.metadata`, crawler page/UI details | open | free-form |
| All build-phase artifacts (analyzer outputs, planting, footprints, tags, crawler seeds and field-access trace) | internal 0.x | never an evaluation input |

---

## 9. Versioning and change rules

- Every object carries `schema` + `schema_version` (Semantic Versioning 2.0.0). `run.json` `contracts` pins all versions in force, including the `families.yaml` schema version and hash.
- **Backward-transitive inside a major:** a consumer written for `1.0.0` must be able to read every `1.y.z`.
  - **MINOR:** add an optional field; add a value to an **open** vocabulary (`review_reason`, `probe_template`, `gateway_reason`, `abort_reason`).
  - **MAJOR:** remove or rename a field; make an optional field required; change a field's meaning; change a **closed** vocabulary (verdict, family, subtype, evidence level, secondary class, expectation tag, step role, gateway verdict, origin, isolation mode, policy source).
  - **PATCH:** wording fixes in this document only.
- A field due for removal is marked `deprecated` for one MINOR release before the MAJOR that removes it.
- A re-freeze of `families.yaml` that changes semantics, families, subtypes, secondary classes or required evidence forces a MAJOR of `vocab` and `finding`.
- **Who may change:** any change to a 1.x contract needs the owner's sign-off and an entry in `CHANGELOG.md` (DR41). Consumers should treat unknown values of *open* vocabularies as "other" and unknown fields as ignorable.

### 9.1 Where the version lives (file names carry no version)

- File names are stable: `run.schema.json`, `event.schema.json`, `finding.schema.json`, `inventory.schema.json`, `vocab.yaml`. Code and consumers refer to these names only, so a version bump changes no path.
- Each file carries its own version, in one place: a JSON Schema in its `$id`, `urn:hk261:contracts:<kind>:<MAJOR.MINOR.PATCH>`; `vocab.yaml` in its `schema_version` key. The schema's `schema_version` `const` repeats the same value and must match.
- `src/store/contracts.py` pins the version the store emits (`CONTRACT_VERSIONS`) and reads each file's version from inside it when loading; if the two differ it refuses to validate (fails closed) instead of silently using another version.
- One version per contract lives on the default branch. Older versions are not kept as parallel files: each released bundle has an immutable git tag `contracts-<bundle version>` (for example `contracts-1.0.0`) and a release archive of this folder. To validate against an exact older version, use the files at that tag (`git show contracts-1.0.0:docs/Contracts/run-1.0.0.schema.json`; tags made before this rule keep the old versioned names). Released files are never edited (Semantic Versioning 2.0.0, rule 3).
- A version bump therefore touches: the file (`$id` or `schema_version`, and the `const`), `CONTRACT_VERSIONS` in `contracts.py`, the examples, `CHANGELOG.md`, and a new tag after the merge.

### 9.2 How the schemas enforce the backward-transitive rule (1.1.1)

- A 1.x schema never pins an exact version: `schema_version`, `contracts.*` and `contracts_version` match `^1\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`. The exact version of the schema itself is only in its `$id`. With an exact `const` (1.0.0 to 1.1.0), a 1.0.0 schema rejected every later 1.x record and the rule above was false for anyone who validated.
- A field that a MINOR makes conditionally required is required only for records of that version or later. Example: `abort` when `status = aborted`, from `run` 1.1.0 on; a 1.0.0 aborted `run.json` without `abort` still validates.
- A `2.x` record fails every 1.x schema on purpose (MAJOR).

---

## 10. Examples (non-normative)

A primary F1 violation:

```json
{"schema":"finding","schema_version":"1.0.0","finding_id":"f-3c1e…","finding_class":"primary",
 "secondary_class":null,"primary_finding_id":null,"linked_secondary_findings":[],
 "run_id":"r-20261214-01","sequence_id":"s-0042","event_id":"e-0042-03","action_id":"s-0042:3",
 "timestamp":"2026-12-14T09:12:03Z","seed":"crapi-seed-v1",
 "verdict":"violation","review_reason":null,"family":"F1","subtype":null,"secondary_families":[],
 "provisional":false,"tenant_unknown":false,
 "expectation":{"tag":"inferred_strong","source":"inferred_runtime","status":"inferred","tier":"strong"},
 "expectation_missing":false,"evidence_level":"E1",
 "target":{"operation_id":"get_vehicle_location","method":"GET","route_template":"/identity/api/v2/vehicle/{vehicleId}/location",
   "resource_type":"vehicle","test_actor":"user_b","test_actor_kind":"inventory",
   "test_actor_context":{"role":"user","tenant":null},"reference_actor":"user_a",
   "object_ref":"obj-17","field":null,"attempted_edge":null},
 "fingerprint":"fp-9a2…","model_version":"m3","probe_template":"F1.non_owner_same_tenant",
 "isolation_mode":"fresh_objects","gateway_verdict":"forwarded","contracts_version":"1.0.0",
 "evidence_common":{"request_event":"e-0042-03","body_diff":{"$.location.latitude":"same_as_owner"},"before_after_state":"n/a"},
 "evidence_family":{"owner_baseline_response":"e-0042-02","test_actor_response":"e-0042-03",
   "object_id_origin":"e-0042-01","nonexistent_id_response":"e-0042-04"}}
```

The same probe against a fixed application would give `"verdict":"safe"` with the same `target`, and an attack on an operation the model knows nothing about gives `"verdict":"needs_review","review_reason":"unknown_expectation","expectation":{"tag":"unknown",…}`. Field values here are illustrative; the operation name and path imitate crAPI's documented BOLA challenge (vehicle location of another user).

---

## 11. Sources for the design (for reviewers)

- `docs/Taxonomy/families.yaml` (frozen): families, verdicts D6, family order D7, allowed-field sources D8, required evidence.
- `docs/Workflows/decisions.md`: DR32–DR36, DR41; Q-39 (`valid_request`), Q-43 (expectation tags), Q-44 (`seed`, `action_id`), Q-45–Q-50 (the rulings that produced this document).
- Proposal and evidence: the review note `data-contracts-freeze-proposal.md` (kept in the project's shared review folder, not in the repository) (SARIF 2.1.0 result kinds and fingerprints; Klees et al., CCS 2018 on matching against ground truth; OWASP Benchmark and VAmPI on recording negative results; Confluent schema-compatibility rules; Semantic Versioning 2.0.0).
