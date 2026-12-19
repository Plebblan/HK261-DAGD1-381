"""Durable, bounded, group-commit write path for proxy and gateway callers."""

from __future__ import annotations

import asyncio
import json
import logging
import sqlite3
import threading
import time
from collections import deque
from dataclasses import asdict, dataclass, is_dataclass
from typing import Any, Mapping

from src.common.control import ControlPort, Signal
from src.common.redaction import redact_log_text

from .store import Store

logger = logging.getLogger(__name__)


class AuditUnavailable(RuntimeError):
    """The audit record could not be durably committed within its deadline."""


@dataclass(frozen=True)
class WriterHealth:
    """Point-in-time view of the writer queue."""

    depth: int                               # records queued or being committed
    uncommitted_bytes: int                   # their serialized size
    pressure: float                          # fullness of the queue, 0..1, by records or bytes
    state: str                               # healthy | throttled | paused | degraded
    last_error: str | None
    pressure_state: str                      # normal | throttled | paused


@dataclass
class _Write:
    """One queued record and the future its caller waits on."""

    kind: str                                # event | response | control
    payload: Any
    loop: asyncio.AbstractEventLoop | None   # loop that owns ``future``
    future: asyncio.Future[Any] | None
    size: int                                # serialized size, counted against queue_max_bytes
    queued_at: float


class StoreWriter:
    """Async admission facade with bounded backpressure and durable acknowledgments."""

    def __init__(
        self,
        store: Store,
        *,
        batch_max_events: int = 50,
        batch_max_ms: int = 5,
        queue_max_events: int = 10_000,
        queue_max_bytes: int = 67_108_864,
        throttle_threshold: float = 0.5,
        pause_threshold: float = 0.9,
        audit_timeout_ms: int = 2_000,
        run_id: str | None = None,
        control: ControlPort | None = None,
        writer_retries: int = 5,
    ):
        if min(batch_max_events, queue_max_events, queue_max_bytes, audit_timeout_ms) <= 0 or batch_max_ms < 0:
            raise ValueError("writer limits must be positive (batch_max_ms may be zero)")
        if not 0 <= throttle_threshold < pause_threshold <= 1:
            raise ValueError("thresholds must satisfy 0 <= throttle < pause <= 1")
        self.store = store
        self.batch_max_events = batch_max_events
        self.batch_max_ms = batch_max_ms / 1000
        self.queue_max_events = queue_max_events
        self.queue_max_bytes = queue_max_bytes
        self.throttle_threshold = throttle_threshold
        self.pause_threshold = pause_threshold
        self.audit_timeout = audit_timeout_ms / 1000
        self.run_id = run_id
        # Queue pressure pushes congestion; `writer_retries` consecutive failed
        # commits push stop(writer_unhealthy).
        self.control = control
        if writer_retries < 1:
            raise ValueError("writer_retries must be positive")
        self.writer_retries = writer_retries
        self._consecutive_failures = 0                  # failed commits in a row
        self._condition = threading.Condition()         # guards every field below
        self._queue: deque[_Write] = deque()
        self._outstanding_events = 0                    # admitted and not yet finished
        self._outstanding_bytes = 0
        self._high_events = 0                           # high-water marks
        self._high_bytes = 0
        self._throttled_seconds = 0.0
        self._paused_seconds = 0.0
        self._last_pressure_change = time.monotonic()
        self._last_pressure_state = "normal"            # normal | throttled | paused
        self._write_failures = 0
        self._incomplete_events = 0                     # events that could not be committed
        self._dropped = 0
        self._last_error: str | None = None
        self._degraded_persisted = False                # the run is already marked degraded in the store
        self._state = "healthy"                         # healthy | degraded; degraded admits nothing
        self._closing = False
        self._thread = threading.Thread(target=self._run, name="store-writer-batcher", daemon=True)
        self._thread.start()

    @staticmethod
    def _size(payload: Any) -> int:
        """Serialized size of a payload in bytes; 1 when it cannot be serialized."""
        try:
            return len(json.dumps(payload, ensure_ascii=False, separators=(",", ":"), default=str).encode("utf-8"))
        except Exception:
            return 1

    @staticmethod
    def _record(value: Any) -> dict[str, Any]:
        """A mapping or dataclass instance as a plain dict."""
        if isinstance(value, Mapping):
            return dict(value)
        if is_dataclass(value) and not isinstance(value, type):
            return asdict(value)
        raise TypeError("writer records must be mappings or dataclass instances")

    def _pressure_locked(self) -> float:
        """Queue fullness 0..1, the larger of the record and byte ratios."""
        event_pressure = self._outstanding_events / self.queue_max_events
        byte_pressure = self._outstanding_bytes / self.queue_max_bytes
        return min(1.0, max(event_pressure, byte_pressure))

    def _set_pressure_state_locked(self, pressure: float, now: float) -> None:
        """Update the pressure state and its time totals; push congestion while not normal."""
        state = "paused" if pressure >= self.pause_threshold else "throttled" if pressure >= self.throttle_threshold else "normal"
        elapsed = max(0.0, now - self._last_pressure_change)
        if self._last_pressure_state == "throttled":
            self._throttled_seconds += elapsed
        elif self._last_pressure_state == "paused":
            self._paused_seconds += elapsed
        self._last_pressure_state = state
        self._last_pressure_change = now
        if state != "normal" and self.control is not None:
            # RunControl coalesces store signals to one decrease per send interval.
            self.control.push(Signal("store", "congestion", f"writer_{state}"))

    def health(self) -> WriterHealth:
        """Current queue depth, pressure and state."""
        with self._condition:
            pressure = self._pressure_locked()
            now = time.monotonic()
            self._set_pressure_state_locked(pressure, now)
            pressure_state = self._last_pressure_state
            state = self._state
            if state == "healthy" and pressure_state == "paused":
                state = "paused"
            elif state == "healthy" and pressure_state == "throttled":
                state = "throttled"
            return WriterHealth(self._outstanding_events, self._outstanding_bytes, pressure, state, self._last_error, pressure_state)

    def _admit(self, item: _Write, timeout: float) -> None:
        """Queue a record, waiting for room until ``timeout``; raises :class:`AuditUnavailable`."""
        deadline = time.monotonic() + timeout
        with self._condition:
            if self._closing or self._state != "healthy":
                raise AuditUnavailable(self._last_error or f"writer is {self._state}")
            while (
                self._outstanding_events >= self.queue_max_events
                or self._outstanding_bytes + item.size > self.queue_max_bytes
            ):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    self._write_failures += 1
                    raise AuditUnavailable("writer queue remained full until audit timeout")
                self._condition.wait(remaining)
                if self._closing or self._state != "healthy":
                    raise AuditUnavailable(self._last_error or f"writer is {self._state}")
            self._outstanding_events += 1
            self._outstanding_bytes += item.size
            self._high_events = max(self._high_events, self._outstanding_events)
            self._high_bytes = max(self._high_bytes, self._outstanding_bytes)
            self._set_pressure_state_locked(self._pressure_locked(), time.monotonic())
            self._queue.append(item)
            self._condition.notify_all()

    async def _submit(self, kind: str, payload: Any, *, size_payload: Any = None) -> Any:
        """Queue a record and wait for its commit, all within the audit timeout."""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self.audit_timeout
        future: asyncio.Future[Any] = loop.create_future()
        item = _Write(kind, payload, loop, future, self._size(payload if size_payload is None else size_payload), time.monotonic())
        try:
            await asyncio.to_thread(self._admit, item, self.audit_timeout)
            remaining = deadline - loop.time()
            if remaining <= 0:
                with self._condition:
                    self._write_failures += 1
                raise AuditUnavailable("audit commit exceeded audit_timeout_ms")
            return await asyncio.wait_for(asyncio.shield(future), timeout=remaining)
        except asyncio.TimeoutError as exc:
            with self._condition:
                self._write_failures += 1
            raise AuditUnavailable("audit commit exceeded audit_timeout_ms") from exc
        except AuditUnavailable:
            raise

    def _note_commit(self, ok: bool) -> None:
        """Count a commit result; too many failures in a row push ``stop(writer_unhealthy)``."""
        with self._condition:
            self._consecutive_failures = 0 if ok else self._consecutive_failures + 1
            exhausted = self._consecutive_failures >= self.writer_retries
        if exhausted and self.control is not None:
            self.control.push(Signal("store", "stop", "writer_unhealthy"))

    async def _submit_counted(self, kind: str, payload: Any) -> Any:
        """``_submit`` that also counts the result; a bad record does not count as a writer failure."""
        try:
            result = await self._submit(kind, payload)
        except AuditUnavailable:
            self._note_commit(False)
            raise
        except BaseException as exc:
            if not self._is_data_error(exc):
                self._note_commit(False)
            raise
        self._note_commit(True)
        return result

    async def write_event(self, event: Mapping[str, Any]) -> None:
        """Commit the request-side event before the caller forwards its request."""
        await self._submit_counted("event", self._record(event))

    async def write_response(self, response: Mapping[str, Any]) -> None:
        """Commit the response side before the caller releases the response."""
        await self._submit_counted("response", self._record(response))

    async def write_control(self, cmd: Any) -> Any:
        """Commit a control operation (method name plus kwargs, or a callable)."""
        return await self._submit_counted("control", cmd)

    def _mark_unhealthy(self, error: str) -> None:
        """Enter ``degraded`` and mark the run degraded in the store once."""
        persist_degraded = False
        with self._condition:
            self._state = "degraded"
            self._last_error = error
            if self.run_id is not None and not self._degraded_persisted:
                self._degraded_persisted = True
                persist_degraded = True
            self._condition.notify_all()
        logger.error("store writer degraded: %s", error, extra={"run_id": self.run_id})
        if persist_degraded:
            threading.Thread(
                target=self._persist_degraded,
                name="store-writer-degraded-marker",
                daemon=True,
            ).start()

    @staticmethod
    def _record_error(item: _Write, error: BaseException) -> str:
        """Redacted error message naming the record that failed."""
        record_id = item.payload.get("event_id") if isinstance(item.payload, Mapping) else None
        context = f" {item.kind} record {record_id}" if record_id else f" {item.kind} record"
        message = redact_log_text(str(error)).strip() or type(error).__name__
        return f"Store write failed after one retry:{context}: {type(error).__name__}: {message}"

    def _persist_degraded(self) -> None:
        """Mark the run degraded in the store; failures are only logged."""
        try:
            self.store.mark_run_degraded(run_id=self.run_id)  # type: ignore[arg-type]
        except Exception:
            logger.exception("store writer could not persist degraded run state", extra={"run_id": self.run_id})

    def _resolve(self, item: _Write, *, result: Any = None, error: BaseException | None = None) -> None:
        """Complete the caller's future from the writer thread."""
        if item.loop is None or item.future is None:
            return
        def finish() -> None:
            if item.future is None or item.future.done():
                return
            if error is None:
                item.future.set_result(result)
            else:
                item.future.set_exception(error)
        try:
            item.loop.call_soon_threadsafe(finish)
        except RuntimeError:
            logger.warning("writer could not resolve a future because its event loop is closed")

    @staticmethod
    def _is_data_error(error: BaseException) -> bool:
        """Is this a fault of the record rather than of the store?"""
        return isinstance(error, (sqlite3.IntegrityError, sqlite3.DataError, ValueError, TypeError, KeyError, OverflowError))

    def _execute_control(self, command: Any) -> Any:
        """Run one control command: a callable on the store, or a listed store method with kwargs."""
        if callable(command):
            return command(self.store)
        if isinstance(command, Mapping):
            method = command.get("method")
            kwargs = command.get("kwargs", {})
        elif isinstance(command, tuple) and len(command) == 2:
            method, kwargs = command
        else:
            raise ValueError("control command must be callable, (method, kwargs), or a mapping")
        if method not in {"create_run", "put_model", "put_finding", "record_actor_session", "add_run_counters", "set_model_version",
                          "merge_event_metadata", "append_control_event"}:
            raise ValueError(f"unsupported store control command: {method!r}")
        return getattr(self.store, method)(**dict(kwargs))

    def _finish_batch(self, batch: list[_Write]) -> None:
        """Commit a batch in one transaction; on failure retry each record alone."""
        if not batch:
            return
        kind = batch[0].kind
        try:
            if kind in {"event", "response"}:
                batch_write = self.store.append_events if kind == "event" else self.store.append_responses
                try:
                    batch_write([item.payload for item in batch])
                    for item in batch:
                        self._resolve(item)
                    return
                except BaseException:
                    logger.exception("store writer batch failed; retrying records individually")
                for item in batch:
                    try:
                        batch_write([item.payload])
                        self._resolve(item)
                    except BaseException as exc:
                        message = self._record_error(item, exc)
                        with self._condition:
                            self._write_failures += 1
                            if kind == "event":
                                self._incomplete_events += 1
                            self._last_error = message
                        if not self._is_data_error(exc):
                            self._mark_unhealthy(message)
                        else:
                            logger.error("%s", message, extra={"run_id": self.run_id})
                        self._resolve(item, error=exc)
            else:
                try:
                    result = self._execute_control(batch[0].payload)
                    self._resolve(batch[0], result=result)
                except BaseException as exc:
                    with self._condition:
                        self._write_failures += 1
                    if not self._is_data_error(exc):
                        self._mark_unhealthy(str(exc))
                    self._resolve(batch[0], error=exc)
        finally:
            size = sum(item.size for item in batch)
            with self._condition:
                self._outstanding_events -= len(batch)
                self._outstanding_bytes -= size
                self._set_pressure_state_locked(self._pressure_locked(), time.monotonic())
                self._condition.notify_all()

    def _run(self) -> None:
        """Writer thread: group queued records of one kind into batches until closed."""
        while True:
            with self._condition:
                while not self._queue:
                    if self._closing:
                        return
                    self._condition.wait()
                first = self._queue.popleft()
                batch = [first]
                deadline = time.monotonic() + self.batch_max_ms
                while first.kind != "control" and len(batch) < self.batch_max_events:
                    while not self._queue and not self._closing:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            break
                        self._condition.wait(remaining)
                    if not self._queue or self._queue[0].kind != first.kind:
                        break
                    batch.append(self._queue.popleft())
            self._finish_batch(batch)

    def flush(self, timeout: float | None = None) -> None:
        """Wait until every queued record is finished; raises if the writer is degraded."""
        deadline = None if timeout is None else time.monotonic() + timeout
        with self._condition:
            while self._outstanding_events:
                remaining = None if deadline is None else deadline - time.monotonic()
                if remaining is not None and remaining <= 0:
                    raise TimeoutError("timed out flushing store writer")
                self._condition.wait(remaining)
            if self._state == "degraded":
                raise AuditUnavailable(self._last_error or "writer is degraded")

    def stats(self) -> dict[str, Any]:
        """Queue statistics for ``run.json`` ``queue_stats``."""
        with self._condition:
            now = time.monotonic()
            self._set_pressure_state_locked(self._pressure_locked(), now)
            return {
                "high_water_events": self._high_events,
                "high_water_bytes": self._high_bytes,
                "seconds_throttled": self._throttled_seconds,
                "seconds_paused": self._paused_seconds,
                "write_failures": self._write_failures,
                "incomplete_events": self._incomplete_events,
                "dropped": self._dropped,
            }

    def close(self, timeout: float | None = None) -> None:
        """Drain the queue, stop the thread and store the final queue statistics."""
        with self._condition:
            if not self._closing:
                self._closing = True
                self._condition.notify_all()
        deadline = None if timeout is None else time.monotonic() + timeout
        with self._condition:
            while self._outstanding_events:
                remaining = None if deadline is None else deadline - time.monotonic()
                if remaining is not None and remaining <= 0:
                    raise TimeoutError("timed out draining store writer")
                self._condition.wait(remaining)
        remaining = None if deadline is None else max(0.0, deadline - time.monotonic())
        self._thread.join(remaining)
        if self._thread.is_alive():
            raise TimeoutError("timed out stopping store writer")
        if self.run_id is not None and self._state == "degraded":
            self.store.mark_run_degraded(run_id=self.run_id)
        if self.run_id is not None:
            final_stats = self.stats()
            final_stats["incomplete_events"] = self.store.count_incomplete_events(run_id=self.run_id)
            self.store.update_queue_stats(run_id=self.run_id, stats=final_stats)
        if self._state == "degraded":
            raise AuditUnavailable(self._last_error or "writer is degraded")

