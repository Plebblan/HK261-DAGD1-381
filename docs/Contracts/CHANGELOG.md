# Output contracts changelog

Rules: README.md §9. Every entry names the contract, the version bump and the decision that approved it.

## 1.1.0 (2026-12-15)

MINOR, approved by the owner 2026-12-15 (DR43; Q-55, Q-56 in `docs/Workflows/decisions.md`). 1.0.0 files are kept unchanged; every 1.1.0 file is readable by a 1.0.0 consumer.

- `run` 1.1.0 (`run-1.1.0.schema.json`): optional `abort {reason, stage, at, control_seq}` (required when `status = aborted`) and `control_summary {decreases, holds, seconds_throttled, min_rate, final_level, resent_steps}`. `status` meanings unchanged.
- `vocab` 1.1.0 (`vocab-1.1.0.yaml`): open `review_reason` gains `throttled_response`; new open list `abort_reason`. Closed lists unchanged.
- `event` and `finding` stay 1.0.0. New provisional export `control.jsonl` (0.x, README §8, Q-54).
- README §7.1: an attack step answered with 429 is re-sent once; the first attempt stays in `events.jsonl` with `metadata.resent_as`, gets no Finding and is counted in `control_summary.resent_steps`.
- New example `examples/run.aborted.example.json`.
- The store still emits 1.0.0 until `src/store/contracts.py` pins the 1.1.0 versions.

## inventory 1.0.0 DRAFT (2026-12-14)

Input contract for `config/<target>/inventory.yaml`, requested by the owner 2026-12-14 for inspection; not frozen. Normative text `INVENTORY.md`, schema `inventory-1.0.0.schema.json`, three non-normative examples. Based on DR31 and the revised INV-1 to INV-5 of `reviews/ai-assist-and-inventory-proposal.md`: `allowed_paths` removed from `hosts` (scope is `gateway.yaml` only); per-role and per-tenant permissions in `business_rules.role_operations`; new `resources` section; `provenance` reserved for DR42. Current `config/*/inventory.yaml` files validate with deprecated forms once `schema_version` and `target_id` are added.

## 1.0.0 (2026-12-14)

First freeze, approved by the owner (DR41; questions Q-45 to Q-50 in `docs/Workflows/decisions.md`).

- Frozen: `vocab` 1.0.0, `run` 1.0.0 (`run.json`), `event` 1.0.0 (`events.jsonl`), `finding` 1.0.0 (`findings.jsonl`).
- New field `Event.step_role` (`prefix`, `baseline`, `attack`, `readback`, `nonexistent_id`), approved by the owner 2026-12-14; it makes Q-46 (only attack steps are judged) checkable from the export.
- Provisional (0.x): object registry, `model_vN`, review queue, build-phase artifacts; SARIF export optional.
- Built on: families.yaml schema 0.1 (frozen); Q-39 (`valid_request`), Q-43 (expectation tags), Q-44 (`seed`, `action_id`).
- Added the same day, before release to the evaluation member (owner request 2026-12-14): standalone JSON Schemas `run-1.0.0.schema.json`, `event-1.0.0.schema.json`, `finding-1.0.0.schema.json` and the `examples/` folder. While generating them against `families.yaml`, three README points were corrected so the two agree (families.yaml wins): F5 evidence also requires `before_after_state`; F2 `role_matrix_cell.value` may be `unknown` on a provisional finding; `violated_invariant` may be null when no constraint is known. A secondary finding copies the verdict, family, target and evidence of its primary (stated explicitly). No version change: 1.0.0 had not been handed out yet.
