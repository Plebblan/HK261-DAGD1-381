# 14. Boundary tests

[Architecture index](../architecture_indepth.md)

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
| `test_build_phase_not_judged` | S4 and S5 events carry `step_role = null` and never produce a Finding ([§10.0](testing-core.md)) |
| `test_probe_sequence_shape` | every S7 sequence has exactly one `attack` step, preceded by its `prefix` and `baseline` ([§10.3](probes/README.md)) |
| `test_oracle_deterministic` | re-judging the same events and model gives byte-identical Findings ([§10.4](oracle/README.md)) |
| `test_oracle_traffic_free` | `src/oracle` imports neither `client` nor `probes` |
| `test_cli_stub_aborts` | `run` reaching a stub stage exits 4 with `abort.reason = stage_not_implemented` and a written export ([§11.3](pipeline/entry-point.md)) |
