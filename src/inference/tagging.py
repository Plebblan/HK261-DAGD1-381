"""GET-first destructiveness tag inference for operations."""

from __future__ import annotations

from enum import Enum
from typing import Any, Sequence


class DestructivenessTag(str, Enum):
    """Operation destructiveness classification used by gateway policy and probes."""

    READ = "read"
    CREATE = "create"
    MUTATE = "mutate"
    ADVANCE = "advance"
    TERMINAL = "terminal"
    SESSION_AFFECTING = "session_affecting"
    UNKNOWN = "unknown"


def infer_destructiveness_tags(
    operations: Sequence[Any],
    events: Sequence[Any] = (),
) -> dict[str, DestructivenessTag]:
    """Assign destructiveness tags using GET-first ordering and observed footprints."""
    raise NotImplementedError("infer_destructiveness_tags is not implemented yet.")
