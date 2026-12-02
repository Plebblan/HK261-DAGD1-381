"""Kill switch support for emergency traffic blocking."""

from __future__ import annotations

import threading


class KillSwitch:
    """Simple in-memory kill switch for the gateway."""

    def __init__(self, enabled: bool = False) -> None:
        self._enabled = bool(enabled)
        self._lock = threading.Lock()

    def enable(self) -> None:
        self.set_enabled(True)

    def disable(self) -> None:
        self.set_enabled(False)

    def set_enabled(self, enabled: bool) -> None:
        with self._lock:
            self._enabled = bool(enabled)

    @property
    def enabled(self) -> bool:
        """Compatibility view for code that previously read the public flag."""
        return self.is_enabled()

    def is_enabled(self) -> bool:
        with self._lock:
            return self._enabled
