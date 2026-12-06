"""Run context and stage result contracts shared across pipeline stages."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping


@dataclass(frozen=True)
class StageResult:
    """Structured output returned by each pipeline stage."""

    stage: str
    status: str = "ok"
    outputs: dict[str, Any] = field(default_factory=dict)
    metrics: dict[str, Any] = field(default_factory=dict)
    errors: tuple[str, ...] = ()


@dataclass
class RunContext:
    """Execution context passed to each stage; stages communicate via store and run_dir."""

    run_id: str
    target_id: str
    run_dir: Path
    config: Mapping[str, Any] = field(default_factory=dict)
    allowlist: Mapping[str, Any] | None = None
    store: Any = None
    dry_run: bool = False
    isolation_mode: str = "read_only"
