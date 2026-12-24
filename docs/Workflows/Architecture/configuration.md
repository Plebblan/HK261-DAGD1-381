# 12. Configuration reference (`config/<target>/config.yaml`, the central configuration file)

[Architecture index](../architecture_indepth.md)

One central file, passed to the entry point with `--config` ([§11.3](pipeline/entry-point.md)). The gateway reads only its scope keys, through the allowlist ([§3](allowlist/README.md), [§4](gateway/README.md)); every other key is read by `client`, run control or a stage. Declared destructiveness, approval scopes and approved patterns were deleted (owner rulings 2026-12-16); which tags each stage may send is fixed in `send_policy.py` ([§10.0](testing-core.md)), and an operation the tester never wants sent goes in `excluded_operations`. Validation fails closed (`common/config.py`).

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
