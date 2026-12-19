"""Typed records accepted and returned by the evidence store (contracts 1.0.0).

Field names follow the output contracts; a Finding is stored and
exported as its contract dict, so it has no dataclass here.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class Run:
    """RunManifest inputs known when a run starts."""

    run_id: str
    target: str | None = None
    started_at: str | None = None
    seed_id: str | None = None               # label of the target's start state, not a random seed
    isolation_mode: str = "fresh_objects"    # fresh_objects | read_only
    policy_source: str = "inferred"          # inferred | hybrid (the inventory had business-rule hints)
    crawler: dict[str, bool] = field(default_factory=lambda: {"enabled": False, "api_permission_discovery": False})
    hashes: dict[str, str] = field(default_factory=dict)    # input name -> SHA-256 of the file
    model_version: str | None = None         # model_vN the run judged against
    status: str = "running"
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class Event:
    """Request side of one Event 1.0.0 record; callers assign event_id."""

    event_id: str
    run_id: str
    ts: str
    origin: str | None = None                # system | crawler | import
    sequence_id: str | None = None           # probe or build sequence the step belongs to
    step_idx: int | None = None              # position of the step in its sequence
    action_id: str | None = None             # "<sequence_id>:<step_idx>", identical across replays
    step_role: str | None = None             # prefix | baseline | attack | readback | nonexistent_id; only attack is judged
    probe_template: str | None = None        # "<family>.<template>" that produced the sequence
    actor: str | None = None
    session_id: str | None = None            # actor session the request was sent with
    operation_id: str | None = None
    method: str | None = None
    host: str | None = None
    path: str | None = None
    query: str | None = None
    route_template: str | None = None        # spec path template the request matched
    gateway_verdict: str | None = None       # forwarded | blocked | imported | ...
    gateway_reason: str | None = None        # why the gateway decided so
    rule_id: str | None = None               # allowlist rule behind the verdict
    status: int | None = None                # HTTP status; None when there was no response
    valid_request: bool | None = None        # probe step: well-formed apart from its one deliberate mutation
    undocumented: bool = False               # operation not in the OpenAPI document
    request_redacted: Any = None
    response_redacted: Any = None
    raw_body_hash: str | None = None         # SHA-256 of the unredacted body
    request_fingerprint: str | None = None   # canonical request hash
    response_hash: str | None = None
    normalized_hash: str | None = None       # hash of the normalized response, used for comparisons
    normalization_version: str | None = None
    before_state_hash: str | None = None     # normalized readback hash before a write
    after_state_hash: str | None = None      # normalized readback hash after a write
    model_version: str | None = None
    source_file: str | None = None           # HAR file an imported event came from
    metadata: dict[str, Any] = field(default_factory=dict)
