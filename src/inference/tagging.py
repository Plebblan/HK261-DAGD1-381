"""GET-first destructiveness tag inference for operations."""

from __future__ import annotations

from enum import Enum
from typing import Any, Sequence


class DestructivenessTag(str, Enum):
    """Operation destructiveness classification used by the send policy and probes.

    Members are listed least to most restrictive, the order of
    ``send_policy.RESTRICTIVENESS``; ``UNKNOWN`` is outside the order.
    """

    READ = "read"                           # no observable change
    CREATE = "create"                       # creates a new object
    MUTATE = "mutate"                       # changes fields of an existing object
    ADVANCE = "advance"                     # moves an object to another workflow state
    TERMINAL_PLANTED = "terminal_planted"   # deletes or takes over an object the run planted
    SESSION_AFFECTING = "session_affecting" # changes or ends the caller's session
    TERMINAL = "terminal"                   # destroys anything else
    UNKNOWN = "unknown"                     # not classified yet


def infer_destructiveness_tags(
    operations: Sequence[Any],
    events: Sequence[Any] = (),
) -> dict[str, DestructivenessTag]:
    """Assign destructiveness tags using GET-first ordering and observed footprints."""
    raise NotImplementedError("infer_destructiveness_tags is not implemented yet.")
