"""Run context and stage result contracts shared across pipeline stages."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

from src.pipeline.progress import Progress


@dataclass(frozen=True)
class StageResult:
    """Structured output returned by each pipeline stage (``status``: ok | skipped)."""

    stage: str
    status: str = "ok"
    outputs: dict[str, Any] = field(default_factory=dict)    # artifact name -> path in the run folder
    metrics: dict[str, Any] = field(default_factory=dict)    # counters reported for the stage
    errors: tuple[str, ...] = ()


@dataclass
class RunContext:
    """Execution context passed to each stage; stages communicate via store and run_dir.

    ``control`` is the run-control port: stages and ``client`` read its
    snapshot and push signals; only the orchestrator's ``RunControl`` changes it.
    """

    run_id: str
    target_id: str
    run_dir: Path
    config: Mapping[str, Any] = field(default_factory=dict)     # parsed configuration file
    allowlist: Mapping[str, Any] | None = None                  # the target's generated allowlist
    store: Any = None                                           # evidence Store
    writer: Any = None                                          # StoreWriter that commits events
    client: Any = None                                          # GatewayClient, the only outbound path
    control: Any = None                                         # run-control port
    dry_run: bool = False                                       # requests are recorded, never sent
    isolation_mode: str = "fresh_objects"                       # fresh_objects | read_only
    seed_id: str | None = None
    hashes: Mapping[str, str] = field(default_factory=dict)     # input name -> SHA-256 of the file
    runs_root: Path = Path("runs")
    inputs: Mapping[str, Any] = field(default_factory=dict)     # openapi, har, inventory paths from the entry point
    stage: str | None = None                                    # stage now running
    session: Any = None                                         # SessionManager shared by the traffic stages
    loop: Any = None                                            # event loop every traffic stage runs its requests on
    run_key: bytes = field(default=b"", repr=False)             # per-run key for keyed hashes; never stored
    progress: Any = field(default_factory=Progress, repr=False)  # terminal display, off by default; stages may call progress.update
