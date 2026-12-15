"""Typed records accepted and returned by the evidence store (contracts 1.0.0, DR41).

Field names follow ``docs/Contracts/README.md``; a Finding is stored and
exported as its contract dict, so it has no dataclass here.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class Run:
    """RunManifest inputs known when a run starts (README §4)."""

    run_id: str
    target: str | None = None
    started_at: str | None = None
    seed_id: str | None = None
    isolation_mode: str = "fresh_objects"
    policy_source: str = "inferred"
    crawler: dict[str, bool] = field(default_factory=lambda: {"enabled": False, "api_permission_discovery": False})
    hashes: dict[str, str] = field(default_factory=dict)
    model_version: str | None = None
    status: str = "running"
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class Event:
    """Request side of one Event 1.0.0 record (README §5); callers assign event_id."""

    event_id: str
    run_id: str
    ts: str
    origin: str | None = None
    sequence_id: str | None = None
    step_idx: int | None = None
    action_id: str | None = None
    step_role: str | None = None
    probe_template: str | None = None
    actor: str | None = None
    session_id: str | None = None
    operation_id: str | None = None
    method: str | None = None
    host: str | None = None
    path: str | None = None
    query: str | None = None
    route_template: str | None = None
    gateway_verdict: str | None = None
    gateway_reason: str | None = None
    rule_id: str | None = None
    status: int | None = None
    valid_request: bool | None = None
    undocumented: bool = False
    request_redacted: Any = None
    response_redacted: Any = None
    raw_body_hash: str | None = None
    request_fingerprint: str | None = None
    response_hash: str | None = None
    normalized_hash: str | None = None
    normalization_version: str | None = None
    before_state_hash: str | None = None
    after_state_hash: str | None = None
    model_version: str | None = None
    source_file: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
