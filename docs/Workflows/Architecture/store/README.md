# 2. `store` (L1) [CORE]

[Architecture index](../../architecture_indepth.md)

Separate database file from the target's. Append-only events; WAL mode; all SQL inside `Store`; no generic `query(sql)`.

**Tables:** `schema_version`, `runs` (isolation_mode, allowlist/config hashes, seed_id, queue_stats), `actor_sessions` (labels only, never tokens), `events` (request side), `event_responses` (response side, merged by the adapter), `model_versions` (immutable), `findings` (typed: one column per top-level `finding` 1.x field, `target`, `expectation`, `evidence_common` and `evidence_family` as JSON; Q-97), `finding_evidence` (`finding_id`, `event_id`, `role`: the events a finding cites, e.g. baseline, attack, readback; Q-97).

**Event fields:** run/workflow/sequence/step ids, ts, origin (`system | crawler | import`; `runtrace` imports arrive as `import`), actor, operation_id, method/host/path/query, gateway_verdict/reason/rule_id, valid_request, redacted request/response, `raw_body_hash`, `request_fingerprint`, `response_hash`, `normalized_hash` + `normalization_version`, before/after state hashes, case_id (import only, see [§13](../lab-side.md)), tag, undocumented, source_file, metadata.

**Store rules**
1. Callers assign `event_id`; append is idempotent on it.
2. Events and model versions are append-only; `put_model` raises on an existing version.
3. The store receives only redacted events; hash-before-redact is enforced in the normalizer and `client`.
4. Timestamps ISO UTC; bodies size-capped; parameterized SQL only.
5. Events return in insertion order within a run.

**`StoreWriter`** (durable write path used by `client`)
- Write-ahead: the request-side event is committed **before** the request is sent; if it cannot be committed within `audit_timeout_ms`, `client` does not send the request (`audit_unavailable`; the audit is a `client` step, not a gateway check, [§5.2](../client/README.md)). The response side is committed before the caller receives the response.
- A crash between the two leaves an event with no response row, reported as `incomplete`; the oracle excludes it and the run summary counts it.
- Group commit: one writer thread drains up to `batch_max_events` or `batch_max_ms` in one transaction, then resolves each caller's future.
- Backpressure: pressure = max(events/queue_max_events, bytes/queue_max_bytes). Below 0.5 normal; 0.5 to 0.9 push a `congestion` signal to the run control (DR43, [§11.2](../pipeline/run-control.md); the writer no longer scales the rate itself); above 0.9 also pause forwarding with a bounded local wait; unhealthy writer or commit over timeout fails closed (the request is not sent) and marks the run `degraded`; after `run_control.writer_retries` consecutive failures the writer pushes `stop(writer_unhealthy)` and the run is aborted (DR43, Q-60). Nothing is dropped.
- Durability: WAL `synchronous=NORMAL` (process-crash safe); `FULL` for power-loss safety.
- Reads use a pooled read-only connection; the pipeline calls `flush()` before evaluating a probe.
- Shutdown: stop forwarding, drain with timeout, close. `runs.queue_stats` records high-water marks, seconds throttled/paused, write failures, incomplete events, dropped (must be 0).
- Tests: crash simulation (every acknowledged event present), forced queue-full, flush read-after-write, idempotent retry, concurrent producers.

Planning: done. Remaining: export of normalized JSONL for coverage (execution-log schema, hash naming).
