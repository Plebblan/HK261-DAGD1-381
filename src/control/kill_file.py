"""Operator stop: the kill-switch file and SIGINT/SIGTERM push ``stop(kill_switch)`` (DR29, DR43)."""

from __future__ import annotations

import signal
import threading
from pathlib import Path

from src.common.control import ControlPort, Signal


class KillFileWatcher:
    """Polls ``path`` every ``interval_s``; the file's existence (or an unreadable path) stops the run."""

    def __init__(self, path: str | Path, control: ControlPort, *, interval_s: float = 1.0) -> None:
        self.path = Path(path)
        self.control = control
        self.interval_s = interval_s
        self._halt = threading.Event()
        self._thread = threading.Thread(target=self._watch, name="kill-file-watcher", daemon=True)

    def start(self) -> "KillFileWatcher":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._halt.set()
        if self._thread.is_alive():
            self._thread.join(timeout=self.interval_s * 2)

    def check(self) -> bool:
        try:
            present = self.path.exists()
        except OSError:
            present = True  # fail closed
        if present:
            self.control.push(Signal("operator", "stop", "kill_switch"))
        return present

    def _watch(self) -> None:
        while not self._halt.is_set():
            if self.check():
                return
            self._halt.wait(self.interval_s)


def install_signal_handlers(control: ControlPort) -> None:
    """SIGINT and SIGTERM push ``stop(kill_switch)``; call from the main thread only."""
    def handler(signum: int, frame: object) -> None:
        control.push(Signal("operator", "stop", "kill_switch"))
    signal.signal(signal.SIGINT, handler)
    signal.signal(signal.SIGTERM, handler)
