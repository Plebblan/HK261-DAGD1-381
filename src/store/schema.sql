-- Evidence store, schema version 5 (contracts 1.1.0: DR41, DR43).
-- Column names follow docs/Contracts/README.md §4-§6. Lab labels (case ids,
-- workflow ids, free-form tags) have no column: DR16.

CREATE TABLE IF NOT EXISTS schema_version (
    version INTEGER NOT NULL,
    applied_at TEXT NOT NULL
);

-- RunManifest inputs (README §4). `counts` is computed at export time from
-- events and findings; `run_counters` holds the coverage counters that only
-- the planning and probe stages know (skipped_by_config, unplanted_operations,
-- expectation_missing_by_oracle, actor_unavailable).
CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    target TEXT,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    status TEXT NOT NULL DEFAULT 'running',
    seed_id TEXT,
    isolation_mode TEXT NOT NULL DEFAULT 'fresh_objects',
    policy_source TEXT NOT NULL DEFAULT 'inferred',
    crawler_enabled INTEGER NOT NULL DEFAULT 0,
    api_permission_discovery INTEGER NOT NULL DEFAULT 0,
    hashes TEXT NOT NULL DEFAULT '{}',
    model_version TEXT,
    contracts TEXT NOT NULL DEFAULT '{}',
    run_counters TEXT NOT NULL DEFAULT '{}',
    queue_stats TEXT,
    abort TEXT,
    control_summary TEXT,
    metadata TEXT NOT NULL DEFAULT '{}'
);

-- Run-control changes (DR43, Q-54), exported as control.jsonl (provisional 0.x).
CREATE TABLE IF NOT EXISTS control_events (
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    seq INTEGER NOT NULL,
    record TEXT NOT NULL,
    PRIMARY KEY (run_id, seq)
);

-- Sessions per actor (DR31): a session id and the credential-source label,
-- never the credential itself.
CREATE TABLE IF NOT EXISTS actor_sessions (
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    actor TEXT NOT NULL,
    session_id TEXT NOT NULL,
    credential_source TEXT,
    PRIMARY KEY (run_id, actor, session_id)
);

-- Event 1.0.0, request side (README §5). The response side lives in
-- event_responses so the write-ahead row exists before the request is sent.
CREATE TABLE IF NOT EXISTS events (
    event_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    ts TEXT NOT NULL,
    origin TEXT,
    sequence_id TEXT,
    step_idx INTEGER,
    action_id TEXT,
    step_role TEXT,
    probe_template TEXT,
    actor TEXT,
    session_id TEXT,
    operation_id TEXT,
    method TEXT, host TEXT, path TEXT, query TEXT,
    route_template TEXT,
    gateway_verdict TEXT, gateway_reason TEXT, rule_id TEXT,
    status INTEGER,
    valid_request INTEGER,
    undocumented INTEGER NOT NULL DEFAULT 0,
    request_redacted TEXT, response_redacted TEXT,
    raw_body_hash TEXT, request_fingerprint TEXT, response_hash TEXT,
    normalized_hash TEXT, normalization_version TEXT,
    before_state_hash TEXT, after_state_hash TEXT,
    model_version TEXT,
    source_file TEXT,
    metadata TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS ev_run ON events(run_id, sequence_id, step_idx);
CREATE INDEX IF NOT EXISTS ev_actor_op ON events(actor, operation_id);
CREATE INDEX IF NOT EXISTS ev_verdict ON events(gateway_verdict);
CREATE INDEX IF NOT EXISTS ev_role ON events(run_id, origin, step_role);

CREATE TABLE IF NOT EXISTS event_responses (
    event_id TEXT PRIMARY KEY REFERENCES events(event_id),
    ts TEXT NOT NULL,
    status INTEGER,
    elapsed_ms REAL,
    response_redacted TEXT,
    response_hash TEXT,
    normalized_hash TEXT,
    normalization_version TEXT,
    before_state_hash TEXT,
    after_state_hash TEXT,
    metadata TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS model_versions (
    version TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    reason TEXT,
    payload TEXT NOT NULL
);

-- Finding 1.0.0 (README §6). `record` is the whole contract object; the other
-- columns are copies kept for indexing and counting.
CREATE TABLE IF NOT EXISTS findings (
    finding_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    event_id TEXT NOT NULL REFERENCES events(event_id),
    sequence_id TEXT NOT NULL,
    finding_class TEXT NOT NULL,
    secondary_class TEXT,
    primary_finding_id TEXT,
    verdict TEXT NOT NULL,
    family TEXT NOT NULL,
    record TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS fi_run ON findings(run_id, finding_class, verdict);
