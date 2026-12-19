"""GET-first destructiveness tag inference for operations."""

from __future__ import annotations

from enum import Enum
from typing import Any, Sequence


class DestructivenessTag(str, Enum):
    """Operation destructiveness classification used by the send policy and probes.

    Members are listed least to most restrictive, the order of
    ``send_policy.RESTRICTIVENESS`` (Q-84); ``UNKNOWN`` is outside the order.
    """

    READ = "read"
    CREATE = "create"
    MUTATE = "mutate"
    ADVANCE = "advance"
    TERMINAL_PLANTED = "terminal_planted"   # deletes or takes over an object the run planted (Q-83)
    SESSION_AFFECTING = "session_affecting"
    TERMINAL = "terminal"                   # destroys anything else
    UNKNOWN = "unknown"


def infer_destructiveness_tags(
    operations: Sequence[Any],
    events: Sequence[Any] = (),
) -> dict[str, DestructivenessTag]:
    """Assign destructiveness tags using GET-first ordering and observed footprints."""
    raise NotImplementedError("infer_destructiveness_tags is not implemented yet.")
