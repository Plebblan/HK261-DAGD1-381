# Output contracts changelog

Rules: README.md §9. Every entry names the contract, the version bump and the decision that approved it.

## 1.2.1 (2026-12-19)

PATCH, approved by the owner, Joichiro, 2026-12-19. Bundle 1.2.1; only `event` changes.

- `event` 1.0.2: a system event whose `sequence_id` starts with `b-` (build-phase step: planting, classification, login; Q-66) has `step_role` null and may have `valid_request` null. Every other system event keeps the 1.0.1 rule: `step_role` in the step-role enum and `valid_request` a boolean.
- Why: README §5 and Q-66 already said that build-phase steps carry a null `step_role`, but `event` 1.0.1 still required the enum and a boolean for every system event, so the export of any run that sent planting or classification requests failed (`step_role: None is not one of […]`) and wrote no `events.jsonl`.
- `src/store/contracts.py` pins `event` 1.0.2 and the bundle 1.2.1. Examples re-stamped (`contracts.bundle`, `contracts.event`, the events' `schema_version`, `contracts_version`) with the new versions only.

## 1.2.0 (2026-12-16)

MINOR, approved by the owner 2026-12-16 (Q-69 in `docs/Workflows/decisions.md`). Bundle 1.2.0; only `vocab` changes.

- `vocab` 1.2.0: open `review_reason` gains `no_observable`: no observation can decide the step, for example an F2 attack when the model has no permitted actor to give the baseline. Not a duplicate: `write_without_readback` stays the reason for a write that has a baseline and lacks only a readback; `unknown_expectation` stays the reason for a missing expectation.
- Consumers accept unknown open values already (README §9), so no consumer change is needed.
- `src/store/contracts.py` pins `vocab` and the bundle at 1.2.0; examples re-stamped (`contracts.bundle`, `contracts.vocab`, `contracts_version`) with the new versions only. `tests/store`: 40 passed.

## Wording clarifications (2026-12-16, no version change)

Approved by the owner 2026-12-16 (Q-66, Q-69 in `docs/Workflows/decisions.md`). No schema, field or vocabulary changed; the schemas already allowed these values.

- README §5 `sequence_id`, `step_idx`: also set on build-phase steps (planting, classification), with ids `b-<stage>-<n>`.
- README §5 `step_role`: null also for build-phase steps; they are never judged (§7.1 unchanged).
- README §5 `valid_request` (c): the baseline condition applies where the template has a baseline (owner for F1, F3-W, F4; a permitted actor for F2); F3-R and F5 have none.

## 1.1.1 (2026-12-16)

PATCH, approved by the owner 2026-12-16. The schemas now match README §9 (a 1.0.0 consumer reads every 1.x file); no field, meaning or vocabulary changed. README §9.2.

- `run` 1.1.1, `event` 1.0.1, `finding` 1.0.1: `schema_version`, `run.contracts.{bundle, run, event, finding, vocab}` and `finding.contracts_version` accept any `1.y.z` instead of one exact `const`. Before, a 1.0.0 schema rejected the 1.1.0 aborted-run example 4 times (`'1.0.0' was expected`), and a finding with `contracts_version` = bundle 1.1.0 failed `finding` 1.0.0.
- `run` 1.1.1: `abort` is required when `status = aborted` only if `schema_version` is 1.1.0 or later, so a 1.0.0 aborted run still validates.
- `vocab` stays 1.1.0; bundle 1.1.1. Examples re-stamped with the new versions only.
- Consumers holding 1.0.0 or 1.1.0 schema files must replace them once with these; from then on every 1.x MINOR or PATCH validates without a file change.

## File layout (2026-12-16, no version change)

Owner request 2026-12-16: file names no longer carry the version, so code that loads a contract does not change when the contract is bumped. No record, field or vocabulary changed; every contract keeps its version.

- Renamed: `run-1.1.0.schema.json` → `run.schema.json`, `event-1.0.0.schema.json` → `event.schema.json`, `finding-1.0.0.schema.json` → `finding.schema.json`, `vocab-1.1.0.yaml` → `vocab.yaml`, `inventory-1.0.0.schema.json` → `inventory.schema.json`.
- Removed from the branch: `run-1.0.0.schema.json`, `vocab-1.0.0.yaml`. They stay reachable, unchanged, at the git tag `contracts-1.0.0` and its release archive (README §9.1).
- `inventory.schema.json` `$id` changed from the relative `inventory-1.0.0.schema.json` to `urn:hk261:contracts:inventory:1.0.0`, like the other schemas (JSON Schema recommends an absolute `$id`). Inventory is still DRAFT, so this is not a contract change.
- `examples/run.example.json` now shows the version in force (`schema_version` 1.1.0 and its `contracts` block); its 1.0.0 form is at the tag.
- `src/store/contracts.py` reads the version from each file and checks it against `CONTRACT_VERSIONS`; the `version=` argument of `validate` is removed.
- Older entries below keep the file names that were in use at the time.

## 1.1.0 (2026-12-15)

MINOR, approved by the owner 2026-12-15 (DR43; Q-55, Q-56 in `docs/Workflows/decisions.md`). 1.0.0 files are kept unchanged; every 1.1.0 file is readable by a 1.0.0 consumer.

- `run` 1.1.0 (`run-1.1.0.schema.json`): optional `abort {reason, stage, at, control_seq}` (required when `status = aborted`) and `control_summary {decreases, holds, seconds_throttled, min_rate, final_level, resent_steps}`. `status` meanings unchanged.
- `vocab` 1.1.0 (`vocab-1.1.0.yaml`): open `review_reason` gains `throttled_response`; new open list `abort_reason`. Closed lists unchanged.
- `event` and `finding` stay 1.0.0. New provisional export `control.jsonl` (0.x, README §8, Q-54).
- README §7.1: an attack step answered with 429 is re-sent once; the first attempt stays in `events.jsonl` with `metadata.resent_as`, gets no Finding and is counted in `control_summary.resent_steps`.
- New example `examples/run.aborted.example.json`.
- The store still emits 1.0.0 until `src/store/contracts.py` pins the 1.1.0 versions.

## Wording clarifications (2026-12-19, no version change)

Approved by the owner 2026-12-19 ("fix the stale README"). No schema, field or vocabulary changed; the 1.x enums keep `probed` and `medium`.

- README §4 `seed_id`: the example `post_capture` replaced by the configured label or the default `unlabeled-<run start, ISO 8601 UTC>` (Q-82).
- README §6 `expectation`: says the tool never emits `status = probed` or `tier = medium` (Q-87, Q-88); the F1 example now shows `status: inferred`.
- README §2.4 `mined` row: "medium/weak ownership rule" → "weak ownership rule".

## inventory 1.0.0 DRAFT, amended 2026-12-26

Added optional `login_operation` on an actor (INVENTORY.md §3, §3.1), for targets with a login operation per role or tenant; omitted = `auth.login_operation`, so existing files are unchanged. It needs the `auth` block and is not allowed on `anonymous`. Approved by the owner 2026-12-26 (Q-78 amended). Still DRAFT, so no version change.

## inventory 1.0.0 DRAFT, amended 2026-12-19

A session may hold its secret written in the file: `password` (logs in with `auth`, fills `{secret}`) or `token` (injected as is), as an alternative to a `credential` reference; exactly one of the three. `auth` is now required for a `password` session too. Rule 1 changes from "No secrets" to "Secrets only in sessions, never in outputs": literal values are registered for redaction and only the redacted view may be hashed or shown to a model. Owner ruling 2026-12-19 (lab targets), DR51. Still DRAFT, so no version change.

## inventory 1.0.0 DRAFT, amended 2026-12-18

Added optional top-level `auth` (INVENTORY.md §3.1): how `login_flow` sessions log in (login operation, body template with placeholders, token location, injection, refresh). `login_flow` now refers to it instead of "named in config". Still DRAFT, so no version change. DR47, Q-78.

## inventory 1.0.0 DRAFT (2026-12-14)

Input contract for `config/<target>/inventory.yaml`, requested by the owner 2026-12-14 for inspection; not frozen. Normative text `INVENTORY.md`, schema `inventory-1.0.0.schema.json`, three non-normative examples. Based on DR31 and the revised INV-1 to INV-5 of `reviews/ai-assist-and-inventory-proposal.md`: `allowed_paths` removed from `hosts` (scope is `gateway.yaml` only); per-role and per-tenant permissions in `business_rules.role_operations`; new `resources` section; `provenance` reserved for DR42. Current `config/*/inventory.yaml` files validate with deprecated forms once `schema_version` and `target_id` are added.

## 1.0.0 (2026-12-14)

First freeze, approved by the owner (DR41; questions Q-45 to Q-50 in `docs/Workflows/decisions.md`).

- Frozen: `vocab` 1.0.0, `run` 1.0.0 (`run.json`), `event` 1.0.0 (`events.jsonl`), `finding` 1.0.0 (`findings.jsonl`).
- New field `Event.step_role` (`prefix`, `baseline`, `attack`, `readback`, `nonexistent_id`), approved by the owner 2026-12-14; it makes Q-46 (only attack steps are judged) checkable from the export.
- Provisional (0.x): object registry, `model_vN`, review queue, build-phase artifacts; SARIF export optional.
- Built on: families.yaml schema 0.1 (frozen); Q-39 (`valid_request`), Q-43 (expectation tags), Q-44 (`seed`, `action_id`).
- Added the same day, before release to the evaluation member (owner request 2026-12-14): standalone JSON Schemas `run-1.0.0.schema.json`, `event-1.0.0.schema.json`, `finding-1.0.0.schema.json` and the `examples/` folder. While generating them against `families.yaml`, three README points were corrected so the two agree (families.yaml wins): F5 evidence also requires `before_after_state`; F2 `role_matrix_cell.value` may be `unknown` on a provisional finding; `violated_invariant` may be null when no constraint is known. A secondary finding copies the verdict, family, target and evidence of its primary (stated explicitly). No version change: 1.0.0 had not been handed out yet.
