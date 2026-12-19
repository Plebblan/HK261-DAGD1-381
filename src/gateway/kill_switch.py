"""Kill switch support for emergency traffic blocking."""

from __future__ import annotations

import threading
from pathlib import Path


class KillSwitch:
    """In-memory and file-based kill switch; fails closed (ON) on read errors."""

    def __init__(
        self,
        enabled: bool = False,
        *,
        file_path: str | Path | None = None,
    ) -> None:
        self._enabled = bool(enabled)
        self._file_path = Path(file_path) if file_path is not None else None
        self._lock = threading.Lock()

    def enable(self) -> None:
        """Turn the in-memory switch on."""
        self.set_enabled(True)

    def disable(self) -> None:
        """Turn the in-memory switch off; an existing kill file still keeps it on."""
        self.set_enabled(False)

    def set_enabled(self, enabled: bool) -> None:
        """Set the in-memory switch."""
        with self._lock:
            self._enabled = bool(enabled)

    @property
    def enabled(self) -> bool:
        """Compatibility view for code that previously read the public flag."""
        return self.is_enabled()

    def is_enabled(self) -> bool:
        """On when set in memory or when the kill file exists; an unreadable file counts as on."""
        with self._lock:
            if self._enabled:
                return True
        if self._file_path is not None:
            try:
                self._file_path.stat()
                self._file_path.read_bytes()
                return True
            except FileNotFoundError:
                return False
            except OSError:
                return True
        return False
