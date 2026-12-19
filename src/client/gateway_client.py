"""Sole HTTP client of the system.

Per request: read the run-control snapshot and wait for the send slot (a
stopped run returns here, unsent) → normalize → ``decide()`` (scope only) →
dry run (recorded, not sent) → admission → write-ahead commit → re-read the
snapshot → send (stdlib ``http.client``, which never follows redirects) →
commit the response → push a run-control signal → return.

Identity (run, actor, session, sequence, step) comes from the caller's
:class:`StepContext`, never from request headers. At most one request
is in flight. Destructiveness is not checked here: the stage planner
decides before calling.
"""

from __future__ import annotations

import asyncio
import hashlib
import http.client
import json
import socket
import ssl
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping
from urllib.parse import urlsplit

from src.client import egress_guard
from src.common.control import ControlPort, ControlState, Signal, parse_retry_after
from src.common.types import VerdictRecord
from src.gateway.budgets import RuntimeBudget
from src.gateway.engine import decide
from src.proxy.normalizer import NormalizationError, NormalizedRequest, normalize_request

DEFAULT_THROTTLE_STATUSES = (429, 504)   # congestion signal (429 also holds on Retry-After)
DEFAULT_STOP_STATUSES = (502, 503)       # stop(target_server_error); 500 is no signal
# Response headers kept in the stored event; the rest are dropped.
_KEPT_RESPONSE_HEADERS = {"content-type", "location", "retry-after", "content-disposition", "etag", "set-cookie"}


class GatewayBlockedError(RuntimeError):
    """Raised or signaled when the gateway policy blocks an outbound request."""


class AuditFailureError(RuntimeError):
    """Write-ahead audit commit failed; the request was not sent (fail closed)."""


class AdmissionError(RuntimeError):
    """A send was attempted without a valid, unused admission token."""


@dataclass(frozen=True)
class StepContext:
    """Who is sending and why: filled by the calling stage's run context (Event 1.0.0 fields)."""

    run_id: str
    origin: str = "system"                   # system | crawler | import
    actor: str | None = None
    session_id: str | None = None            # actor session used for the request
    sequence_id: str | None = None
    step_idx: int | None = None              # position in the sequence
    step_role: str | None = None             # prefix | baseline | attack | readback | nonexistent_id
    probe_template: str | None = None        # "<family>.<template>" of the sequence
    valid_request: bool | None = None        # the step is well-formed apart from its deliberate mutation
    model_version: str | None = None         # model_vN the step was planned from


@dataclass(frozen=True)
class AdmissionToken:
    """Single-use admission token issued after ``decide()`` returns forwarded."""

    token_id: str
    event_id: str                            # event the admitted request is recorded under
    run_id: str
    verdict: VerdictRecord                   # the forwarded verdict the token rests on
    issued_at: str
    host: str = ""                           # the only host the token admits
    port: int = 0


@dataclass(frozen=True)
class ClientResponse:
    """Outcome of one step. ``status`` is None when nothing came back (blocked, not sent, timeout)."""

    status: int | None
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    gateway_verdict: str = "forwarded"       # forwarded | blocked | dry_run | not_sent
    gateway_reason: str | None = None
    event_id: str | None = None              # None when nothing was recorded
    response_hash: str | None = None
    error: str | None = None                 # not_sent:<reason> | timeout | transport:<exception>[: <certificate check message>]
    resent_from: str | None = None           # event of the 429 attempt this step re-sent


def transport_detail(exc: BaseException) -> str:
    """Exception type, plus the certificate check's message for a TLS verification failure."""
    message = getattr(exc, "verify_message", None)
    return f"{type(exc).__name__}: {message}" if message else type(exc).__name__


def _utc_now() -> str:
    """Current UTC time, ISO-8601 with milliseconds and ``Z``."""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class GatewayClient:
    """In-process HTTP(S) client enforcing gateway policy, write-ahead audit, run control and no redirects."""

    def __init__(
        self,
        *,
        base_url: str,
        allowlist: Mapping[str, Any] | None,
        config: Mapping[str, Any],
        store_writer: Any,
        control: ControlPort,
        budget: RuntimeBudget | None = None,
        profile: str = "strict",
        tls_trust_path: Path | None = None,
        timeout_s: float = 30.0,
        max_body_bytes: int = 5_000_000,
        clock: Callable[[], float] = time.monotonic,
        event_ids: Callable[[], str] | None = None,
    ) -> None:
        parts = urlsplit(base_url)
        if parts.scheme not in {"http", "https"} or not parts.hostname or parts.path not in {"", "/"} or parts.query:
            raise ValueError("base_url must be scheme://host[:port] with no path or query")
        self.scheme = parts.scheme
        self.netloc = parts.netloc
        self.allowlist = allowlist
        self.config = dict(config)
        self.dry_run = bool(self.config.get("dry_run", False))   # recorded, never sent
        self.store_writer = store_writer
        self.control = control
        self.budget = budget or RuntimeBudget.from_config({"max_requests_per_run": (config.get("budgets") or {}).get("max_requests_per_run", 0)})
        self.profile = profile
        self.timeout_s = timeout_s
        self.max_body_bytes = max_body_bytes
        self._clock = clock
        self._event_ids = event_ids or (lambda: uuid.uuid4().hex)
        self._tls = ssl.create_default_context(cafile=str(tls_trust_path)) if tls_trust_path else ssl.create_default_context()
        run_control = dict(config.get("run_control") or {})
        self._throttle_statuses = frozenset(run_control.get("throttle_statuses") or DEFAULT_THROTTLE_STATUSES)
        self._stop_statuses = frozenset(run_control.get("stop_statuses") or DEFAULT_STOP_STATUSES)
        self._serial = asyncio.Lock()          # one request in flight
        self._issued: set[str] = set()         # unused admission tokens
        self._last_send: float | None = None   # clock time of the last send, for the rate slot

    # ------------------------------------------------------------------ public
    async def check_connection(self) -> str | None:
        """Open and close one connection to the target (TCP, plus the TLS handshake for https); sends no HTTP request.

        Returns None when the target answers, else ``"<code> <detail>"`` with
        code ``connection_refused``, ``timeout``, ``tls_error`` or ``transport``.
        A dry run never connects and returns None.
        """
        if self.dry_run:
            return None
        parts = urlsplit(f"{self.scheme}://{self.netloc}")
        host = parts.hostname or ""
        port = parts.port or (443 if self.scheme == "https" else 80)

        def probe() -> None:
            with egress_guard.admitted(host, port):
                with socket.create_connection((host, port), timeout=self.timeout_s) as raw:
                    if self.scheme == "https":
                        with self._tls.wrap_socket(raw, server_hostname=host):
                            pass

        try:
            await asyncio.to_thread(probe)
        except (TimeoutError, socket.timeout):
            return "timeout"
        except ssl.SSLError as exc:
            return f"tls_error {transport_detail(exc)}"
        except ConnectionRefusedError:
            return "connection_refused"
        except OSError as exc:
            return f"transport {transport_detail(exc)}"
        return None

    async def request(
        self,
        method: str,
        path: str,
        *,
        step: StepContext,
        query: str = "",
        headers: Mapping[str, str] | None = None,
        body: bytes | str | None = None,
    ) -> ClientResponse:
        """Send one step through the safety path. A 429 on a system step is re-sent once."""
        async with self._serial:
            first = await self._attempt(method, path, step=step, query=query, headers=headers, body=body)
            if first.status != 429 or step.origin != "system" or self.control.snapshot().stopped:
                return first
            retry = await self._attempt(method, path, step=step, query=query, headers=headers, body=body)
            if retry.event_id is not None and first.event_id is not None:
                await self.store_writer.write_control(("merge_event_metadata", {"event_id": first.event_id, "patch": {"resent_as": retry.event_id}}))
                note = getattr(self.control, "note_resent", None)
                if callable(note):
                    note()
            return ClientResponse(**{**retry.__dict__, "resent_from": first.event_id})

    # ------------------------------------------------------------------ steps
    async def _attempt(self, method: str, path: str, *, step: StepContext, query: str,
                       headers: Mapping[str, str] | None, body: bytes | str | None) -> ClientResponse:
        """One pass of the safety path for one request, recording its event and response."""
        snapshot = await self._wait_for_slot()
        if snapshot.stopped:
            # Nothing was attempted, so no event.
            return ClientResponse(None, gateway_verdict="not_sent", gateway_reason=snapshot.reason,
                                  error=f"not_sent:{snapshot.reason or 'stopped'}")
        event_id = self._event_ids()
        try:
            normalized = normalize_request(method=method, scheme=self.scheme, host=self.netloc, path=path,
                                           query=query, headers=headers, body=body, actor=step.actor,
                                           origin=step.origin, run_id=step.run_id)
        except NormalizationError:
            verdict = VerdictRecord("blocked", "non_canonical")
            await self._write_ahead(self._event(event_id, step, snapshot, verdict, None, method, path, query, body))
            return ClientResponse(None, gateway_verdict="blocked", gateway_reason="non_canonical", event_id=event_id)

        verdict = decide(normalized.gateway_request, allowlist=self.allowlist, profile=self.profile)
        if verdict.action == "forwarded":
            exhausted = self.budget.check()
            if exhausted is not None:
                verdict = exhausted
        if verdict.action == "forwarded" and self.dry_run:
            verdict = VerdictRecord("dry_run", "dry_run", allowlist_rule=verdict.allowlist_rule,
                                    tags=verdict.tags, metadata=verdict.metadata)
        event = self._event(event_id, step, snapshot, verdict, normalized, method, path, query, body)
        if verdict.action != "forwarded":
            await self._write_ahead(event)
            return ClientResponse(None, gateway_verdict=verdict.action, gateway_reason=verdict.reason, event_id=event_id)

        host, port = self._host_port()
        admission = AdmissionToken(uuid.uuid4().hex, event_id, step.run_id, verdict, _utc_now(), host, port)
        self._issued.add(admission.token_id)
        try:
            await self._write_ahead(event)
        except AuditFailureError:
            self._issued.discard(admission.token_id)
            raise
        if self.control.snapshot().stopped:
            self._issued.discard(admission.token_id)
            await self.store_writer.write_control(("merge_event_metadata", {"event_id": event_id, "patch": {"not_sent_reason": "kill_switch"}}))
            return ClientResponse(None, gateway_verdict="forwarded", gateway_reason=verdict.reason, event_id=event_id, error="not_sent:kill_switch")

        started = self._clock()
        self._last_send = started
        self.budget.record_forwarded()
        try:
            status, response_headers, raw = await asyncio.to_thread(self._send_with_admission, normalized, admission)
        except (TimeoutError, socket.timeout):
            self.control.push(Signal("client", "congestion", "timeout", event_id=event_id))
            return ClientResponse(None, event_id=event_id, gateway_reason=verdict.reason, error="timeout")
        except OSError as exc:
            # A refused or reset connection is taken as a target fault, not load:
            # no signal; the step stays incomplete.
            return ClientResponse(None, event_id=event_id, gateway_reason=verdict.reason, error=f"transport:{transport_detail(exc)}")
        elapsed_ms = (self._clock() - started) * 1000
        response_hash = hashlib.sha256(raw).hexdigest()
        await self.store_writer.write_response({
            "event_id": event_id,
            "status": status,
            "elapsed_ms": round(elapsed_ms, 3),
            "response_redacted": _body_record(raw, response_headers.get("content-type")),
            "response_hash": response_hash,
            "metadata": {"headers": {k: v for k, v in response_headers.items() if k in _KEPT_RESPONSE_HEADERS},
                         "body_bytes": len(raw)},
        })
        self._signal(status, response_headers, event_id)
        return ClientResponse(status, response_headers, raw, "forwarded", verdict.reason, event_id, response_hash)

    async def _wait_for_slot(self) -> ControlState:
        """Wait for ``max(last_send + 1/rate, hold_until)``; Retry-After only ever slows sending."""
        while True:
            snapshot = self.control.snapshot()
            if snapshot.stopped:
                return snapshot
            now = self._clock()
            ready = 0.0 if self._last_send is None else self._last_send + 1.0 / snapshot.rate
            if snapshot.hold_until is not None:
                ready = max(ready, snapshot.hold_until)
            if ready <= now:
                return snapshot
            await asyncio.sleep(min(ready - now, 1.0))  # re-read: a stop must not wait for the slot

    async def _write_ahead(self, event: dict[str, Any]) -> None:
        """Commit the event before anything is sent; any failure raises :class:`AuditFailureError`."""
        try:
            await self.store_writer.write_event(event)
        except Exception as exc:  # any failure to commit means the request is not sent
            raise AuditFailureError(f"write-ahead commit failed: {type(exc).__name__}") from exc

    def _signal(self, status: int, headers: Mapping[str, str], event_id: str) -> None:
        """Classify the response and push at most one rate signal per request."""
        if status in self._stop_statuses:
            self.control.push(Signal("client", "stop", "target_server_error", event_id=event_id))
            return
        if status in self._throttle_statuses:
            self.control.push(Signal("client", "congestion", f"status_{status}", event_id=event_id))
            if status == 429:
                wait = parse_retry_after(headers.get("retry-after"))
                if wait is not None:
                    self.control.push(Signal("client", "hold", "retry_after", until=self._clock() + wait, event_id=event_id))
            return
        self.control.push(Signal("client", "ack", event_id=event_id))

    # ------------------------------------------------------------------ transport
    def _host_port(self) -> tuple[str, int]:
        """Host and port of ``base_url``, with the scheme's default port."""
        parts = urlsplit(f"{self.scheme}://{self.netloc}")
        return str(parts.hostname), parts.port or (443 if self.scheme == "https" else 80)

    def _send_with_admission(self, normalized: NormalizedRequest, admission: AdmissionToken) -> tuple[int, dict[str, str], bytes]:
        """Send without following redirects; only with an unused admission token for this host."""
        if admission.token_id not in self._issued:
            raise AdmissionError("send without a valid admission token")
        self._issued.discard(admission.token_id)
        request = normalized.gateway_request
        target = request.path + (f"?{normalized.query}" if normalized.query else "")
        if f"{self.scheme}://{request.host}{target}" != normalized.canonical_url:
            raise AdmissionError("prepared URL differs from the canonical URL")
        body = request.body.encode("utf-8") if isinstance(request.body, str) else request.body
        with egress_guard.admitted(admission.host, admission.port):
            if self.scheme == "https":
                conn: http.client.HTTPConnection = http.client.HTTPSConnection(admission.host, admission.port, timeout=self.timeout_s, context=self._tls)
            else:
                conn = http.client.HTTPConnection(admission.host, admission.port, timeout=self.timeout_s)
            try:
                conn.request(request.method, target, body=body, headers=dict(normalized.headers_lower))
                response = conn.getresponse()
                raw = response.read(self.max_body_bytes + 1)
                headers = {name.lower(): value for name, value in response.getheaders()}
                if len(raw) > self.max_body_bytes:
                    raw = raw[: self.max_body_bytes]
                    headers["x-client-truncated"] = "true"
                return response.status, headers, raw
            finally:
                conn.close()

    # ------------------------------------------------------------------ records
    def _event(self, event_id: str, step: StepContext, snapshot: ControlState, verdict: VerdictRecord,
               normalized: NormalizedRequest | None, method: str, path: str, query: str,
               body: bytes | str | None) -> dict[str, Any]:
        """Request-side event record of one step; works without a normalized request too."""
        match = verdict.metadata or {}
        request = normalized.gateway_request if normalized else None
        return {
            "event_id": event_id,
            "run_id": step.run_id,
            "ts": _utc_now(),
            "origin": step.origin,
            "sequence_id": step.sequence_id,
            "step_idx": step.step_idx,
            "step_role": step.step_role,
            "probe_template": step.probe_template,
            "actor": step.actor,
            "session_id": step.session_id,
            "operation_id": match.get("operation_id"),
            "method": request.method if request else str(method).upper(),
            "host": request.host if request else self.netloc,
            "path": request.path if request else str(path),
            "query": (normalized.query if normalized else str(query)) or None,
            "route_template": match.get("route_template"),
            "gateway_verdict": verdict.action,
            "gateway_reason": verdict.reason,
            "rule_id": verdict.allowlist_rule,
            "valid_request": step.valid_request,
            "undocumented": "undocumented" in verdict.tags,
            "request_redacted": {"headers": dict(normalized.headers_lower) if normalized else {},
                                 "body": _body_record(_bytes(body), (normalized.headers_lower.get("content-type") if normalized else None))},
            "raw_body_hash": normalized.raw_body_hash if normalized else hashlib.sha256(_bytes(body)).hexdigest(),
            "request_fingerprint": normalized.request_fingerprint if normalized else hashlib.sha256(f"{method} {path}?{query}".encode("utf-8", "replace")).hexdigest(),
            "model_version": step.model_version,
            "metadata": {"control": snapshot.stamp()},
        }


def _bytes(body: bytes | str | None) -> bytes:
    """Body as bytes; a missing body is empty."""
    if body is None:
        return b""
    return body.encode("utf-8") if isinstance(body, str) else bytes(body)


def _body_record(raw: bytes, content_type: str | None) -> Any:
    """JSON bodies are stored parsed (so redaction can see keys); others as text. Redaction happens in the store."""
    if not raw:
        return None
    text = raw.decode("utf-8", "replace")
    if content_type and "json" in content_type.lower():
        try:
            return json.loads(text)
        except ValueError:
            pass
    return text
