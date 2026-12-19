"""Terminal progress display of a pipeline run, on stderr only.

Display only: nothing here reaches the store, events, exports or any
contract file. Three modes: ``live`` (a TTY: one animated line per stage),
``plain`` (no TTY, or ``NO_COLOR``: one line when a stage starts and one
when it ends) and ``off`` (``--no-progress`` or under pytest).
"""

from __future__ import annotations

import os
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Mapping, TextIO

# Stage name -> (number shown in the label, what the stage is doing).
STAGE_LABELS: dict[str, tuple[str, str]] = {
    "ingest": ("S1", "importing HAR traffic"),
    "crawl": ("S1b", "crawling the target"),
    "analyze": ("S2", "analyzing the spec and flows"),
    "allowlist": ("S3", "registering the allowlist"),
    "plant": ("S4", "planting owned objects"),
    "infer": ("S5", "inferring read tags and list visibility"),
    "assemble_freeze": ("S6", "assembling and freezing the model"),
    "probe": ("S7", "probing"),
    "oracle": ("S8", "judging probe results"),
    "report": ("S9", "writing the report"),
}
LAST_STAGE = "S9"            # denominator of the stage label

# Stage name -> metric keys shown when the stage ends, in order.
KEY_METRICS: dict[str, tuple[str, ...]] = {
    "ingest": ("har_files", "events"),
    "analyze": ("operations", "resource_types", "flows"),
    "allowlist": ("entries", "excluded_operations"),
    "plant": ("planted", "planted_objects", "live_sessions"),
    "infer": ("learned_tags", "read", "projections", "skipped"),
    "assemble_freeze": ("types", "conflicts", "review_entries"),
}

SPINNER = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"   # frames of the live spinner
TICK_S = 0.1                # seconds between spinner frames

# Exit code -> what it means for the user.
EXIT_MEANINGS: dict[int, str] = {
    0: "run finished",
    1: "run finished degraded",
    2: "bad arguments, input or configuration",
    4: "run aborted",
}


def choose_mode(*, enabled: bool = True, stream: TextIO | None = None, env: Mapping[str, str] | None = None) -> str:
    """Display mode for a stream: live | plain | off."""
    env = os.environ if env is None else env
    stream = stream or sys.stderr
    if not enabled or "PYTEST_CURRENT_TEST" in env:
        return "off"
    if "NO_COLOR" in env or not getattr(stream, "isatty", lambda: False)():
        return "plain"
    return "live"


def stage_label(name: str) -> str:
    """``[S4/S9] plant   planting owned objects``."""
    number, verb = STAGE_LABELS.get(name, ("S?", name))
    return f"[{number}/{LAST_STAGE}] {name:<15} {verb}"


def key_metrics(name: str, metrics: Mapping[str, Any]) -> str:
    """Two or three of a stage's metrics, formatted for one line."""
    values = dict(metrics)
    if name == "plant" and "planted_types" in values and "targets" in values:
        values["planted"] = f"{values['planted_types']}/{values['targets']} types"
    keys = KEY_METRICS.get(name) or tuple(k for k, v in values.items() if isinstance(v, (int, float, str)) and not isinstance(v, bool))[:3]
    parts = [f"{key.replace('_', ' ')} {values[key]}" for key in keys if key in values and key != "reason"]
    return ", ".join(parts[:3])


@dataclass
class _Row:
    """One stage line of the summary table."""

    name: str
    status: str = "running"                   # running | ok | skipped | stopped | error
    seconds: float = 0.0
    detail: str = ""                          # key metrics or the stop reason


@dataclass
class Progress:
    """Stage-by-stage progress of one run.

    The runner calls ``run_start``, ``stage_start``, ``stage_end`` or
    ``stage_failed`` and ``run_end``. Stages may call ``update`` with a
    counter; every call is a no-op when the display is off.
    """

    mode: str = "off"                                    # live | plain | off
    stream: TextIO = field(default_factory=lambda: sys.stderr)
    rows: list[_Row] = field(default_factory=list)
    _started: float = 0.0                                # monotonic start of the running stage
    _counter: str = ""                                   # "label done/total" of the running stage
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    _stop: threading.Event = field(default_factory=threading.Event, repr=False)
    _thread: threading.Thread | None = field(default=None, repr=False)

    @classmethod
    def for_cli(cls, *, enabled: bool = True, stream: TextIO | None = None) -> "Progress":
        """A display on stderr, in the mode the terminal and environment allow."""
        stream = stream or sys.stderr
        return cls(mode=choose_mode(enabled=enabled, stream=stream), stream=stream)

    @property
    def on(self) -> bool:
        """True when anything is displayed."""
        return self.mode != "off"

    def _write(self, text: str) -> None:
        self.stream.write(text)
        self.stream.flush()

    def run_start(self, *, run_id: str, target: str, dry_run: bool) -> None:
        """Header line of the run."""
        if self.on:
            self._write(f"run {run_id} on {target}{' (dry run)' if dry_run else ''}\n")

    def stage_start(self, name: str) -> None:
        """A stage begins: start its line."""
        if not self.on:
            return
        self.rows.append(_Row(name))
        self._started = time.monotonic()
        self._counter = ""
        if self.mode == "plain":
            self._write(f"{stage_label(name)} …\n")
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._spin, name="progress", daemon=True)
        self._thread.start()

    def update(self, *, done: int | None = None, total: int | None = None, label: str | None = None) -> None:
        """Counter of the running stage, e.g. ``update(done=3, total=7, label="creates")``."""
        if not self.on or not self.rows:
            return
        count = f"{done}/{total}" if done is not None and total is not None else (str(done) if done is not None else "")
        with self._lock:
            self._counter = " ".join(part for part in (label, count) if part)

    def stage_end(self, result: Any) -> None:
        """A stage returned its result: ok, or skipped with its reason."""
        if not self.on or not self.rows:
            return
        name = self.rows[-1].name
        metrics = dict(getattr(result, "metrics", {}) or {})
        if getattr(result, "status", "ok") == "skipped":
            self._close("skipped", str(metrics.get("reason") or "skipped"))
        else:
            self._close("ok", key_metrics(name, metrics))

    def stage_failed(self, *, status: str, reason: str) -> None:
        """A stage raised: ``stopped`` (with the stop reason) or ``error``."""
        if self.on and self.rows and self.rows[-1].status == "running":
            self._close(status, reason)

    def run_end(self, *, status: str, stop_reason: str | None = None) -> None:
        """Summary table of every stage that ran, and the run status."""
        if not self.on:
            return
        if self.rows and self.rows[-1].status == "running":
            self._close("stopped", stop_reason or "stopped")
        width = max([len(r.name) for r in self.rows] + [5])
        lines = ["", f"{'stage':<{width}}  {'status':<8} {'time':>7}  details"]
        for row in self.rows:
            lines.append(f"{row.name:<{width}}  {row.status:<8} {row.seconds:>6.1f}s  {row.detail}")
        lines.append(f"run {status}" + (f" ({stop_reason})" if stop_reason else ""))
        self._write("\n".join(lines) + "\n")

    def notice(self, text: str) -> None:
        """One warning line on stderr, shown even when the display is off; it never carries a secret."""
        with self._lock:
            prefix = "\r\033[2K" if self.mode == "live" and self._thread is not None else ""
            self.stream.write(f"{prefix}! {text}\n")
            self.stream.flush()

    def footer(self, *, run_dir: Any, exit_code: int) -> None:
        """Where the run folder is and what the exit code means."""
        if self.on:
            meaning = EXIT_MEANINGS.get(exit_code, "unknown")
            self._write(f"run folder: {run_dir}\nexit code {exit_code}: {meaning}\n")

    # ------------------------------------------------------------------ internals
    def _close(self, status: str, detail: str) -> None:
        """Stop the spinner and print the stage's final line."""
        self._stop.set()
        if self._thread is not None:
            self._thread.join()
            self._thread = None
        row = self.rows[-1]
        row.status = status
        row.seconds = time.monotonic() - self._started
        row.detail = detail
        mark = {"ok": "✓ ok", "skipped": "– skipped", "stopped": "! stopped", "error": "✗ error"}[status]
        line = f"{stage_label(row.name)}  {mark}  {row.seconds:.1f}s" + (f"  {detail}" if detail else "")
        self._write(("\r\033[2K" if self.mode == "live" else "") + line + "\n")

    def _spin(self) -> None:
        """Redraw the running stage's line until the stage ends."""
        frame = 0
        while not self._stop.wait(TICK_S):
            with self._lock:
                counter = self._counter
                name = self.rows[-1].name
                elapsed = time.monotonic() - self._started
                text = f"{SPINNER[frame % len(SPINNER)]} {stage_label(name)}…  {elapsed:.0f}s" + (f"  {counter}" if counter else "")
                self._write("\r\033[2K" + text)
            frame += 1


