"""Run context and stage result contracts shared across pipeline stages."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping


@dataclass(frozen=True)
class StageResult:
    """Structured output returned by each pipeline stage (``status``: ok | skipped)."""

    stage: str
    status: str = "ok"
    outputs: dict[str, Any] = field(default_factory=dict)
    metrics: dict[str, Any] = field(default_factory=dict)
    errors: tuple[str, ...] = ()


@dataclass
class RunContext:
    """Execution context passed to each stage; stages communicate via store and run_dir.

    ``control`` is the run-control port (DR43): stages and ``client`` read its
    snapshot and push signals; only the orchestrator's ``RunControl`` changes it.
    """

    run_id: str
    target_id: str
    run_dir: Path
    config: Mapping[str, Any] = field(default_factory=dict)
    allowlist: Mapping[str, Any] | None = None
    store: Any = None
    writer: Any = None
    client: Any = None
    control: Any = None
    dry_run: bool = False
    isolation_mode: str = "fresh_objects"   # DR11 default; read_only is the only alternative
    seed_id: str | None = None
    hashes: Mapping[str, str] = field(default_factory=dict)
    runs_root: Path = Path("runs")
    inputs: Mapping[str, Any] = field(default_factory=dict)   # openapi, har, inventory paths from the entry point (in-depth §11.3)
    stage: str | None = None
