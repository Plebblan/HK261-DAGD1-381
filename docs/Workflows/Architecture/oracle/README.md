# 10.4 `oracle` (S8) [CORE]

[Architecture index](../../architecture_indepth.md)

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
| Target data in body (E1 reads) | the planted object's own data appears in the non-owner's response (Q-68), decided in two tiers (Q-76): (1) the response equals the owner baseline of the same sequence after the volatile mask → served; (2) otherwise at least one **distinctive** owner-specific leaf matches by keyed hash (Q-51) → served. Distinctive: outside the type's public projection (union over its list operations), not volatile, and its value differs between this object and the other planted objects of the type; booleans and enum values never count alone; the run tag is preferred. Then the projection and expectation rules decide the verdict. When every field of an equal response is inside the type's public projection, the match is a violation only under a `declared` expectation; under an inferred one the verdict is `needs_review`, reason `implicit_allowance` (Q-76, amended 2026-12-26). Pre-existing objects never enter: every probe id comes from the registry (`valid_request` (b)). [A] based on the assumption that two independently created objects differ in at least one free-text or id-like field | [C] Autorize (fingerprint comparison, tier 1); [P] BACScan D1 (similarity alone unreliable); [T] Q-51, Q-68, Q-76, DR39 |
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

Store impact: the typed `findings` table and the `finding_evidence` link table ([§2](../store/README.md), Q-97; PR-8).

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

**Build order.** (1) `judgeable` + `build` (Finding from fixed inputs, schema-valid); (2) `d7`; (3) `effect` for reads (E1) and writes (E3) on F1 and F2 fixtures; (4) `expectation` + `combine`; (5) `secondary`; (6) F3, F4, F5 effect rules. Done when F1 and F2 are detected on planted cases with replay.
