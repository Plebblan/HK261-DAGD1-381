"""SQLite adapter. All SQL and database connections live in this module."""

from __future__ import annotations

import json
import logging
import queue
import sqlite3
import threading
import uuid
import time
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping, Generator
from urllib.parse import quote

from src.common.logging import log_context
from src.common.redaction import redact_payload

from . import contracts

logger = logging.getLogger(__name__)

_SCHEMA_VERSION = 5  # schema of contracts 1.1.0; an older store is refused
_MAX_JSON_BYTES = 1_000_000   # largest serialized JSON column; bodies over it are truncated
# Columns of the events table, in insert order.
_EVENT_COLUMNS = (
    "event_id run_id ts origin sequence_id step_idx action_id step_role probe_template "
    "actor session_id operation_id method host path query route_template "
    "gateway_verdict gateway_reason rule_id status valid_request undocumented "
    "request_redacted response_redacted raw_body_hash request_fingerprint response_hash "
    "normalized_hash normalization_version before_state_hash after_state_hash "
    "model_version source_file metadata"
).split()
# Optional create_run fields.
_RUN_FIELDS = {
    "started_at", "seed_id", "isolation_mode", "policy_source", "crawler", "hashes",
    "model_version", "status", "metadata",
}
# Store-internal run states: `running` until finish_run; then a RunManifest status.
_RUN_STATES = {"running", *contracts.RUN_STATUSES}
# Fields an event_responses row may carry.
_RESPONSE_FIELDS = {
    "event_id", "ts", "status", "elapsed_ms", "response_redacted", "response_hash",
    "normalized_hash", "normalization_version", "before_state_hash", "after_state_hash", "metadata",
}


def _utc_now() -> str:
    """Current UTC time, ISO-8601 with milliseconds and ``Z``."""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _json(value: Any, *, truncate: bool = False) -> str:
    """Canonical JSON for a column; too large raises, or with ``truncate`` becomes a preview record."""
    encoded = json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True, default=str)
    raw = encoded.encode("utf-8")
    if len(raw) > _MAX_JSON_BYTES:
        if not truncate:
            raise ValueError(f"serialized value exceeds {_MAX_JSON_BYTES} bytes")
        encoded = json.dumps({"_truncated": True, "original_bytes": len(raw), "preview": raw[:_MAX_JSON_BYTES // 2].decode("utf-8", "ignore")}, ensure_ascii=False, separators=(",", ":"))
    return encoded


class Store:
    """Narrow SQLite API with one serialized writer and independent readers."""

    def __init__(
        self,
        path: str | Path,
        *,
        synchronous: str = "NORMAL",
        read_pool_size: int = 4,
    ):
        if synchronous.upper() not in {"OFF", "NORMAL", "FULL", "EXTRA"}:
            raise ValueError("synchronous must be OFF, NORMAL, FULL, or EXTRA")
        if read_pool_size < 1:
            raise ValueError("read_pool_size must be positive")
        self.path = str(path)
        self._uri = self.path == ":memory:"                    # in-memory store, opened as a shared-cache URI
        self._synchronous = synchronous.upper()
        self._readers: queue.LifoQueue[sqlite3.Connection] = queue.LifoQueue(read_pool_size)   # idle read connections
        self._reader_count = 0                                 # read connections opened
        self._reader_lock = threading.Condition()
        self._reader_leases = 0                                # read connections in use
        self._read_pool_size = read_pool_size
        if self._uri:
            self.path = f"file:store-{uuid.uuid4().hex}?mode=memory&cache=shared"
        else:
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._queue: queue.Queue[Any] = queue.Queue()          # (fn, done, result, log context) for the writer thread; None stops it
        self._closed = False
        self._ready = threading.Event()                        # set once the writer thread has opened the schema
        self._startup_error: BaseException | None = None
        self._writer = threading.Thread(target=self._writer_main, name="store-writer", daemon=True)
        self._writer.start()
        self._ready.wait()
        if self._startup_error is not None:
            self._writer.join()
            raise RuntimeError("store structure initialization failed") from self._startup_error

    def _connect(self, *, read_only: bool = False) -> sqlite3.Connection:
        """Open a connection with the store's pragmas; ``read_only`` refuses every write."""
        database = self.path
        uri = self._uri
        if read_only and not self._uri:
            database = f"file:{quote(str(Path(self.path).resolve()))}?mode=ro"
            uri = True
        conn = sqlite3.connect(database, timeout=5.0, check_same_thread=False, uri=uri)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=5000")
        conn.execute("PRAGMA foreign_keys=ON")
        if read_only:
            conn.execute("PRAGMA query_only=ON")
        return conn

    def _get_read_connection(self, timeout: float | None = None) -> sqlite3.Connection:
        """Take an idle read connection or open one, waiting while the pool is full."""
        end_time = time.monotonic() + timeout if timeout is not None else None
        with self._reader_lock:
            while True:
                if self._closed:
                    raise RuntimeError("Store is closed")
                try:
                    conn = self._readers.get_nowait()
                    return conn
                except queue.Empty:
                    if self._reader_count < self._read_pool_size:
                        self._reader_count += 1
                        try:
                            return self._connect(read_only=True)
                        except BaseException:
                            self._reader_count -= 1
                            self._reader_lock.notify_all()
                            raise
                    remaining = None if end_time is None else end_time - time.monotonic()
                    if remaining is not None and remaining <= 0:
                        raise TimeoutError("timed out waiting for a read connection")
                    self._reader_lock.wait(timeout=remaining)

    @contextmanager
    def _read_connection(self, timeout: float | None = None) -> Generator[sqlite3.Connection, None, None]:
        """Lease a read connection for the ``with`` block and return it to the pool."""
        with self._reader_lock:
            conn = self._get_read_connection(timeout=timeout)
            self._reader_leases += 1
        try:
            yield conn
        finally:
            with self._reader_lock:
                self._reader_leases -= 1
                if self._closed:
                    conn.close()
                    self._reader_count -= 1
                else:
                    self._readers.put(conn)
                self._reader_lock.notify_all()

    def _writer_main(self) -> None:
        """Writer thread: open and check the schema, then run queued writes one by one, each in its own transaction."""
        try:
            conn = self._connect()
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute(f"PRAGMA synchronous={self._synchronous}")
            schema = Path(__file__).with_name("schema.sql").read_text(encoding="utf-8")
            existing = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='schema_version'").fetchone()
            if existing is not None:
                stored = conn.execute("SELECT MAX(version) FROM schema_version").fetchone()[0]
                if stored is not None and stored < _SCHEMA_VERSION:
                    # Older rows lack contract fields (v3: step_role, action_id; v4: abort,
                    # control_events); a half-migrated run would export an incomplete
                    # record. Runs are reproducible from their inputs, so re-run instead.
                    raise RuntimeError(
                        f"store schema v{stored} predates the contracts in force (v{_SCHEMA_VERSION}); "
                        "re-run ingest into a new store"
                    )
            conn.executescript(schema)
            latest_version = conn.execute("SELECT MAX(version) FROM schema_version").fetchone()[0]
            if latest_version is None or latest_version < _SCHEMA_VERSION:
                conn.execute("INSERT INTO schema_version(version, applied_at) VALUES (?, ?)", (_SCHEMA_VERSION, _utc_now()))
                conn.commit()
        except SystemExit as exc:
            logger.exception("store structure_failure: system exit during initialization (exit_code=%r)", exc.code)
            self._startup_error = exc
            self._ready.set()
            return
        except SyntaxError:
            logger.exception("store structure_failure: Python syntax error while loading store structure")
            self._startup_error = SyntaxError("store structure contains invalid Python syntax")
            self._ready.set()
            return
        except RuntimeError as exc:
            logger.exception("store structure_failure: %s", exc)
            self._startup_error = exc
            self._ready.set()
            return
        except sqlite3.Error:
            logger.exception("store structure_failure: schema SQL or database structure is invalid")
            self._startup_error = RuntimeError("store schema SQL or database structure is invalid")
            self._ready.set()
            return
        except Exception as exc:
            logger.exception("store structure_failure: schema or database initialization failed")
            self._startup_error = exc
            self._ready.set()
            return
        self._ready.set()
        while True:
            item = self._queue.get()
            if item is None:
                break
            fn, done, result, context = item
            with log_context(**context):
                try:
                    result.append(fn(conn))
                    conn.commit()
                except SystemExit as exc:
                    conn.rollback()
                    logger.exception("store action_failure: system exit during database action")
                    result.append(exc)
                except BaseException as exc:
                    conn.rollback()
                    if isinstance(exc, sqlite3.IntegrityError):
                        logger.exception("store action_failure: insert constraint failure")
                    else:
                        logger.exception("store action_failure: database action failed")
                    result.append(exc)
                finally:
                    done.set()
        conn.close()

    def _write(
        self,
        fn: Callable[[sqlite3.Connection], Any],
        *,
        run_id: str | None = None,
        event_id: str | None = None,
        operation_id: str | None = None,
    ) -> Any:
        """Run ``fn`` on the writer thread and return its result or raise its error."""
        if self._closed:
            raise RuntimeError("Store is closed")
        done = threading.Event()
        result: list[Any] = []
        context = {
            "run_id": run_id,
            "event_id": event_id,
            "operation_id": operation_id,
        }
        self._queue.put((fn, done, result, context))
        done.wait()
        if not result:
            raise RuntimeError("Store writer stopped before completing the action")
        value = result[0]
        if isinstance(value, BaseException):
            raise value
        return value

    @staticmethod
    def _record(row: sqlite3.Row, json_fields: tuple[str, ...] = ()) -> dict[str, Any]:
        """A row as a dict with the named JSON columns decoded."""
        result = dict(row)
        for key in json_fields:
            if result.get(key) is not None:
                result[key] = json.loads(result[key])
        return result

    def create_run(self, *, run_id: str, target: str | None = None, **kwargs: Any) -> None:
        """Open a run with the RunManifest inputs known at start.

        ``crawler`` is ``{enabled, api_permission_discovery}``; ``hashes`` holds
        ``config, allowlist, tags, inventory, hints, families_yaml``. Contract
        versions are pinned here so a later code change cannot relabel the run.
        """
        unknown = set(kwargs) - _RUN_FIELDS
        if unknown:
            raise TypeError(f"unknown run fields: {', '.join(sorted(unknown))}")
        isolation_mode = kwargs.get("isolation_mode") or "fresh_objects"
        if isolation_mode not in contracts.ISOLATION_MODES:
            raise ValueError(f"isolation_mode must be one of {sorted(contracts.ISOLATION_MODES)}")
        policy_source = kwargs.get("policy_source") or "inferred"
        if policy_source not in contracts.POLICY_SOURCES:
            raise ValueError(f"policy_source must be one of {sorted(contracts.POLICY_SOURCES)}")
        status = kwargs.get("status") or "running"
        if status not in _RUN_STATES:
            raise ValueError(f"run status must be one of {sorted(_RUN_STATES)}")
        crawler = kwargs.get("crawler") or {}
        if not isinstance(crawler, Mapping) or set(crawler) - {"enabled", "api_permission_discovery"}:
            raise ValueError("crawler must be a mapping with enabled and api_permission_discovery")
        crawler_enabled = bool(crawler.get("enabled", False))
        api_permission_discovery = bool(crawler.get("api_permission_discovery", False))
        if api_permission_discovery and not crawler_enabled:
            raise ValueError("crawler.api_permission_discovery requires crawler.enabled: discovery runs inside the crawl")
        hashes = {key: value for key, value in dict(kwargs.get("hashes") or {}).items() if value is not None}
        if any(not isinstance(value, str) or not value for value in hashes.values()):
            raise ValueError("run hashes must be non-empty strings")
        fields = {
            "run_id": run_id,
            "target": target,
            "started_at": kwargs.get("started_at") or _utc_now(),
            "status": status,
            "seed_id": kwargs.get("seed_id"),
            "isolation_mode": isolation_mode,
            "policy_source": policy_source,
            "crawler_enabled": int(crawler_enabled),
            "api_permission_discovery": int(api_permission_discovery),
            "hashes": _json(hashes),
            "model_version": kwargs.get("model_version"),
            "contracts": _json(contracts.CONTRACT_VERSIONS),
            "metadata": _json(redact_payload(kwargs.get("metadata") or {})),
        }
        columns = list(fields)
        sql = f"INSERT INTO runs ({', '.join(columns)}) VALUES ({', '.join('?' for _ in columns)})"
        self._write(
            lambda conn: conn.execute(sql, [fields[key] for key in columns]),
            run_id=run_id,
        )

    def get_run(self, *, run_id: str) -> dict[str, Any] | None:
        """The run row with its JSON columns decoded and ``crawler`` rebuilt; None when unknown."""
        with self._read_connection() as conn:
            with closing(conn.execute("SELECT * FROM runs WHERE run_id = ?", (run_id,))) as cursor:
                row = cursor.fetchone()
        if row is None:
            return None
        record = self._record(row, ("hashes", "contracts", "run_counters", "queue_stats", "abort", "control_summary", "metadata"))
        record["crawler"] = {
            "enabled": bool(record.pop("crawler_enabled")),
            "api_permission_discovery": bool(record.pop("api_permission_discovery")),
        }
        return record

    def set_model_version(self, *, run_id: str, model_version: str) -> None:
        """Record the frozen model (S6 ``model_vN``) the probes and oracle use."""
        self._write(
            lambda conn: conn.execute("UPDATE runs SET model_version = ? WHERE run_id = ?", (model_version, run_id)),
            run_id=run_id,
        )

    def add_run_counters(self, *, run_id: str, counters: Mapping[str, int]) -> None:
        """Add to the coverage counters that no event records.

        Keys: ``skipped_by_config``, ``unplanted_operations``, ``actor_unavailable``
        and ``expectation_missing_by_oracle.<oracle_type>``.
        """
        unknown = set(counters) - contracts.RUN_COUNTER_KEYS
        if unknown:
            raise ValueError(f"unknown run counters: {', '.join(sorted(unknown))}")
        if any(not isinstance(value, int) or isinstance(value, bool) or value < 0 for value in counters.values()):
            raise ValueError("run counters must be non-negative integers")

        def write(conn: sqlite3.Connection) -> None:
            row = conn.execute("SELECT run_counters FROM runs WHERE run_id = ?", (run_id,)).fetchone()
            if row is None:
                raise ValueError(f"unknown run: {run_id}")
            current = json.loads(row["run_counters"] or "{}")
            for key, value in counters.items():
                current[key] = current.get(key, 0) + value
            conn.execute("UPDATE runs SET run_counters = ? WHERE run_id = ?", (_json(current), run_id))

        self._write(write, run_id=run_id)

    def record_actor_session(self, *, run_id: str, actor: str, session_id: str | None = None, credential_source: str | None = None) -> None:
        """One row per actor session; the credential itself is never stored."""
        session = session_id or f"sess-{actor}"
        self._write(
            lambda conn: conn.execute(
                "INSERT INTO actor_sessions(run_id, actor, session_id, credential_source) VALUES (?, ?, ?, ?) "
                "ON CONFLICT(run_id, actor, session_id) DO UPDATE SET credential_source=COALESCE(excluded.credential_source, actor_sessions.credential_source)",
                (run_id, actor, session, credential_source),
            ),
            run_id=run_id,
        )

    def list_actor_sessions(self, *, run_id: str) -> list[dict[str, Any]]:
        """Actor sessions of a run, sorted by actor and session id."""
        with self._read_connection() as conn:
            with closing(conn.execute("SELECT actor, session_id, credential_source FROM actor_sessions WHERE run_id = ? ORDER BY actor, session_id", (run_id,))) as cursor:
                return [dict(row) for row in cursor]

    @staticmethod
    def _prepare_event(item: Mapping[str, Any]) -> dict[str, Any]:
        """Validate an event and turn it into a row: vocabulary checked, payloads redacted and serialized."""
        unknown = set(item) - set(_EVENT_COLUMNS)
        if unknown:
            raise TypeError(f"unknown event fields: {', '.join(sorted(unknown))}")
        if not item.get("event_id") or not item.get("run_id"):
            raise ValueError("event_id and run_id are required")
        event = {column: item.get(column) for column in _EVENT_COLUMNS}
        _check_event_vocabulary(event)
        event["ts"] = event["ts"] or _utc_now()
        event["undocumented"] = int(bool(event["undocumented"]))
        event["valid_request"] = None if event["valid_request"] is None else int(bool(event["valid_request"]))
        for key in ("request_redacted", "response_redacted"):
            if event[key] is not None:
                event[key] = _json(redact_payload(event[key]), truncate=True)
        event["metadata"] = _json(redact_payload(event["metadata"] or {}))
        return event

    def append_event(self, *, event_id: str, run_id: str, **kwargs: Any) -> None:
        """Store one request-side event."""
        self.append_events([{"event_id": event_id, "run_id": run_id, **kwargs}])

    def append_events(self, events: list[Mapping[str, Any]]) -> int:
        """Store request-side events in one transaction; returns how many were new."""
        prepared = [self._prepare_event(item) for item in events]

        def write(conn: sqlite3.Connection) -> int:
            inserted = 0
            for event in prepared:
                cursor = conn.execute(
                    f"INSERT INTO events ({', '.join(_EVENT_COLUMNS)}) VALUES ({', '.join('?' for _ in _EVENT_COLUMNS)}) ON CONFLICT(event_id) DO NOTHING",
                    [event[key] for key in _EVENT_COLUMNS],
                )
                inserted += cursor.rowcount
            return inserted

        context: dict[str, str | None] = {}
        if prepared:
            run_ids = {item["run_id"] for item in prepared}
            if len(run_ids) == 1:
                context["run_id"] = prepared[0]["run_id"]
            if len(prepared) == 1:
                context["event_id"] = prepared[0]["event_id"]
                context["operation_id"] = prepared[0]["operation_id"]
        return self._write(write, **context)

    def append_responses(self, responses: list[dict[str, Any]]) -> int:
        """Atomically commit response-side records for previously stored events."""
        prepared = []
        for response in responses:
            unknown = set(response) - _RESPONSE_FIELDS
            if unknown:
                raise TypeError(f"unknown response fields: {', '.join(sorted(unknown))}")
            if not response.get("event_id"):
                raise ValueError("event_id is required for a response")
            row = dict(response)
            body = row.get("response_redacted")
            metadata = redact_payload(row.get("metadata") or {})
            prepared.append({
                "event_id": row["event_id"],
                "ts": row.get("ts") or _utc_now(),
                "status": row.get("status"),
                "elapsed_ms": row.get("elapsed_ms"),
                "response_redacted": _json(redact_payload(body), truncate=True) if body is not None else None,
                "response_hash": row.get("response_hash"),
                "normalized_hash": row.get("normalized_hash"),
                "normalization_version": row.get("normalization_version"),
                "before_state_hash": row.get("before_state_hash"),
                "after_state_hash": row.get("after_state_hash"),
                "metadata": _json(metadata),
            })

        def write(conn: sqlite3.Connection) -> int:
            inserted = 0
            for row in prepared:
                cursor = conn.execute(
                    "INSERT INTO event_responses(event_id, ts, status, elapsed_ms, response_redacted, response_hash, normalized_hash, normalization_version, before_state_hash, after_state_hash, metadata) VALUES (:event_id, :ts, :status, :elapsed_ms, :response_redacted, :response_hash, :normalized_hash, :normalization_version, :before_state_hash, :after_state_hash, :metadata) ON CONFLICT(event_id) DO NOTHING",
                    row,
                )
                inserted += cursor.rowcount
            return inserted

        context: dict[str, str | None] = {}
        if len(prepared) == 1:
            context["event_id"] = prepared[0]["event_id"]
        return self._write(write, **context)

    def update_queue_stats(self, *, run_id: str, stats: Mapping[str, Any]) -> None:
        """Persist final writer counters once the run has stopped accepting writes."""
        self._write(
            lambda conn: conn.execute("UPDATE runs SET queue_stats = ? WHERE run_id = ?", (_json(stats), run_id)),
            run_id=run_id,
        )

    def finish_run(
        self,
        *,
        run_id: str,
        status: str,
        stats: Mapping[str, Any] | None = None,
        abort: Mapping[str, Any] | None = None,
        control_summary: Mapping[str, Any] | None = None,
    ) -> None:
        """Persist the final RunManifest status (``ok | degraded | aborted``) and writer counters.

        A run already marked ``degraded`` by the audit writer stays degraded
        unless it is being aborted. ``aborted`` needs ``abort {reason, stage, at,
        control_seq}``; ``control_summary`` is the run-control summary.
        """
        if status not in contracts.RUN_STATUSES:
            raise ValueError(f"run status must be one of {sorted(contracts.RUN_STATUSES)}")
        if (status == "aborted") != (abort is not None):
            raise ValueError("abort is given exactly when status is aborted (run 1.1.0)")
        self._write(
            lambda conn: conn.execute(
                "UPDATE runs SET status = CASE WHEN status = 'degraded' AND ? = 'ok' THEN 'degraded' ELSE ? END, "
                "finished_at = ?, queue_stats = ?, abort = ?, control_summary = ? WHERE run_id = ?",
                (status, status, _utc_now(), _json(stats or {}),
                 _json(dict(abort)) if abort is not None else None,
                 _json(dict(control_summary)) if control_summary is not None else None, run_id),
            ),
            run_id=run_id,
        )

    def append_control_event(self, *, run_id: str, record: Mapping[str, Any]) -> None:
        """Log one run-control change."""
        seq = record.get("seq")
        if not isinstance(seq, int) or seq < 0:
            raise ValueError("control event needs a non-negative integer seq")
        payload = _json(redact_payload(dict(record)))
        self._write(
            lambda conn: conn.execute("INSERT INTO control_events(run_id, seq, record) VALUES (?, ?, ?)", (run_id, seq, payload)),
            run_id=run_id,
        )

    def list_control_events(self, *, run_id: str) -> list[dict[str, Any]]:
        """Run-control changes of a run, in ``seq`` order."""
        with self._read_connection() as conn:
            with closing(conn.execute("SELECT record FROM control_events WHERE run_id = ? ORDER BY seq", (run_id,))) as cursor:
                return [json.loads(row["record"]) for row in cursor]

    def merge_event_metadata(self, *, event_id: str, patch: Mapping[str, Any]) -> None:
        """Add keys to a stored event's open ``metadata`` (``not_sent_reason``, ``resent_as``).

        Only new keys are accepted: evidence already written is never rewritten.
        """
        def write(conn: sqlite3.Connection) -> None:
            row = conn.execute("SELECT metadata FROM events WHERE event_id = ?", (event_id,)).fetchone()
            if row is None:
                raise ValueError(f"unknown event: {event_id}")
            current = json.loads(row["metadata"] or "{}")
            clash = set(current) & set(patch)
            if clash:
                raise ValueError(f"metadata keys already set: {', '.join(sorted(clash))}")
            current.update(redact_payload(dict(patch)))
            conn.execute("UPDATE events SET metadata = ? WHERE event_id = ?", (_json(current), event_id))

        self._write(write, event_id=event_id)

    def mark_run_degraded(self, *, run_id: str) -> None:
        """Record that audit availability forced the run to fail closed."""
        self._write(
            lambda conn: conn.execute("UPDATE runs SET status = 'degraded' WHERE run_id = ?", (run_id,)),
            run_id=run_id,
        )

    def get_events(self, *, run_id: str, actor: str | None = None, operation_id: str | None = None, verdict: str | None = None, limit: int | None = None) -> Iterator[dict[str, Any]]:
        """Yield a run's events in insertion order using a pooled read-only connection."""
        clauses = ["run_id = ?"]
        params = [run_id]
        for column, value in (("actor", actor), ("operation_id", operation_id), ("gateway_verdict", verdict)):
            if value is not None:
                clauses.append(f"{column} = ?")
                params.append(value)
        sql = f"SELECT events.*, event_responses.ts AS response_ts, event_responses.status AS response_status, event_responses.elapsed_ms AS response_elapsed_ms, event_responses.response_redacted AS committed_response, event_responses.response_hash AS committed_response_hash, event_responses.normalized_hash AS response_normalized_hash, event_responses.normalization_version AS response_normalization_version, event_responses.before_state_hash AS response_before_state_hash, event_responses.after_state_hash AS response_after_state_hash, event_responses.metadata AS response_metadata FROM events LEFT JOIN event_responses USING(event_id) WHERE {' AND '.join('events.' + clause for clause in clauses)} ORDER BY events.rowid"
        if limit is not None:
            if limit < 0:
                raise ValueError("limit must be non-negative")
            sql += " LIMIT ?"
            params.append(limit)
        with self._read_connection() as conn:
            with closing(conn.execute(sql, params)) as cursor:
                for row in cursor:
                    item = self._record(row, ("request_redacted", "response_redacted", "metadata", "committed_response", "response_metadata"))
                    if item.get("response_ts") is not None:
                        item["response_redacted"] = item.pop("committed_response")
                        item["status"] = item.pop("response_status")
                        item["elapsed_ms"] = item.pop("response_elapsed_ms")
                        committed_hash = item.pop("committed_response_hash")
                        if committed_hash is not None:
                            item["response_hash"] = committed_hash
                        for key in ("normalized_hash", "normalization_version", "before_state_hash", "after_state_hash"):
                            response_key = f"response_{key}"
                            if item.get(response_key) is not None:
                                item[key] = item[response_key]
                            item.pop(response_key, None)
                        item["response_metadata"] = item.pop("response_metadata")
                        item["incomplete"] = False
                    else:
                        item["incomplete"] = (
                            item.get("gateway_verdict") == "forwarded"
                            and item.get("response_redacted") is None
                        )
                        for key in ("committed_response", "response_status", "response_elapsed_ms", "committed_response_hash", "response_normalized_hash", "response_normalization_version", "response_before_state_hash", "response_after_state_hash", "response_metadata"):
                            item.pop(key, None)
                    yield item

    def count_incomplete_events(self, *, run_id: str) -> int:
        """Forwarded events of a run that have no response."""
        with self._read_connection() as conn:
            with closing(conn.execute(
                "SELECT COUNT(*) FROM events LEFT JOIN event_responses USING(event_id) WHERE events.run_id = ? AND events.gateway_verdict = 'forwarded' AND event_responses.event_id IS NULL AND events.response_redacted IS NULL",
                (run_id,),
            )) as cursor:
                return cursor.fetchone()[0]

    def put_model(self, *, version: str, payload: Any, reason: str | None = None, model_name: str | None = None) -> None:
        """Store a model version once; an existing version is never replaced."""
        if model_name:
            version = f"{model_name}:{version}"
        def write(conn: sqlite3.Connection) -> None:
            try:
                conn.execute("INSERT INTO model_versions(version, created_at, reason, payload) VALUES (?, ?, ?, ?)", (version, _utc_now(), reason, _json(payload)))
            except sqlite3.IntegrityError as exc:
                raise ValueError(f"model version already exists: {version}") from exc
        self._write(write)

    def get_model(self, *, version: str | None = None, model_name: str | None = None) -> Any:
        """The stored payload of a model version; None when unknown."""
        if version is None:
            raise ValueError("version is required")
        key = f"{model_name}:{version}" if model_name else version
        with self._read_connection() as conn:
            with closing(conn.execute("SELECT payload FROM model_versions WHERE version = ?", (key,))) as cursor:
                row = cursor.fetchone()
        return json.loads(row["payload"]) if row else None

    def put_finding(self, record: Mapping[str, Any]) -> None:
        """Store one Finding 1.0.0; re-judging replaces it under the same id.

        The record is validated against the frozen schema before it is written,
        and its id must be the deterministic id from ``contracts.finding_id``.
        """
        finding = dict(record)
        contracts.validate("finding", finding)
        expected = contracts.finding_id(finding["run_id"], finding["event_id"], finding["finding_class"], finding["secondary_class"])
        if finding["finding_id"] != expected:
            raise contracts.ContractViolation(f"finding_id must be deterministic so that re-judging replaces it: expected {expected}")
        row = {
            "finding_id": finding["finding_id"],
            "run_id": finding["run_id"],
            "event_id": finding["event_id"],
            "sequence_id": finding["sequence_id"],
            "finding_class": finding["finding_class"],
            "secondary_class": finding["secondary_class"],
            "primary_finding_id": finding["primary_finding_id"],
            "verdict": finding["verdict"],
            "family": finding["family"],
            "record": _json(finding),
            "created_at": _utc_now(),
        }
        names = list(row)
        updates = ", ".join(f"{key}=excluded.{key}" for key in names if key not in {"finding_id", "created_at"})
        sql = f"INSERT INTO findings ({', '.join(names)}) VALUES ({', '.join('?' for _ in names)}) ON CONFLICT(finding_id) DO UPDATE SET {updates}"
        self._write(
            lambda conn: conn.execute(sql, [row[key] for key in names]),
            run_id=row["run_id"],
            event_id=row["event_id"],
        )

    def list_findings(self, *, run_id: str, finding_class: str | None = None, verdict: str | None = None) -> list[dict[str, Any]]:
        """Return the stored Finding records of a run in insertion order."""
        sql = "SELECT record FROM findings WHERE run_id = ?"
        params = [run_id]
        for column, value in (("finding_class", finding_class), ("verdict", verdict)):
            if value is not None:
                sql += f" AND {column} = ?"
                params.append(value)
        sql += " ORDER BY rowid"
        with self._read_connection() as conn:
            with closing(conn.execute(sql, params)) as cursor:
                return [json.loads(row["record"]) for row in cursor]

    def close(self) -> None:
        """Stop the writer thread and close every connection once all leases are back."""
        with self._reader_lock:
            if not self._closed:
                self._closed = True
                self._reader_lock.notify_all()
        if self._writer.is_alive():
            self._queue.put(None)
            self._writer.join()
        with self._reader_lock:
            while self._reader_leases:
                self._reader_lock.wait()
            while True:
                try:
                    self._readers.get_nowait().close()
                    self._reader_count -= 1
                except queue.Empty:
                    break

    def __enter__(self) -> "Store":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()


# Sequence-id prefix of build-phase system events: b-<stage>-<n>.
BUILD_SEQUENCE_PREFIX = "b-"


def _check_event_vocabulary(event: Mapping[str, Any]) -> None:
    """Fail closed on closed-vocabulary values and on system steps that cannot be judged."""
    origin = event.get("origin")
    if origin is not None and origin not in contracts.ORIGINS:
        raise ValueError(f"origin must be one of {sorted(contracts.ORIGINS)}, got {origin!r}")
    verdict = event.get("gateway_verdict")
    if verdict is not None and verdict not in contracts.GATEWAY_VERDICTS:
        raise ValueError(f"gateway_verdict must be one of {sorted(contracts.GATEWAY_VERDICTS)}, got {verdict!r}")
    role = event.get("step_role")
    if origin == "system":
        sequence_id = event.get("sequence_id")
        step_idx = event.get("step_idx")
        if not sequence_id or not isinstance(step_idx, int) or isinstance(step_idx, bool) or step_idx < 0:
            raise ValueError("system events need sequence_id and a non-negative step_idx")
        build_phase = str(sequence_id).startswith(BUILD_SEQUENCE_PREFIX)
        if build_phase:
            # Build-phase steps (planting, classification, login) are never judged.
            if role is not None:
                raise ValueError("build-phase events (sequence_id b-...) have no step_role")
        elif role not in contracts.STEP_ROLES:
            raise ValueError(f"system events need step_role in {sorted(contracts.STEP_ROLES)}")
        expected = contracts.action_id(sequence_id, step_idx)
        if event.get("action_id") is None:
            event["action_id"] = expected  # type: ignore[index]
        elif event["action_id"] != expected:
            raise ValueError(f"action_id must be {expected!r} so that it is identical across replays")
        if event.get("valid_request") is None and not build_phase:
            raise ValueError("system events need valid_request: the oracle judges only valid requests")
    elif role is not None or event.get("action_id") is not None:
        raise ValueError("step_role and action_id are set only on system events")
