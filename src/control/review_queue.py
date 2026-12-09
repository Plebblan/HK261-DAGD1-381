"""File-based review queue and reusable decision storage."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Mapping, Sequence


def write_review_queue(
    path: Path,
    entries: Sequence[Mapping[str, Any]],
) -> None:
    """Write review_queue.json with the supplied review entries."""
    raise NotImplementedError("write_review_queue is not implemented yet.")


def read_stored_decisions(
    path: Path,
    *,
    operation_id: str | None = None,
    resource_type: str | None = None,
) -> list[dict[str, Any]]:
    """Read decisions reusable by endpoint or resource type."""
    raise NotImplementedError("read_stored_decisions is not implemented yet.")


__all__ = ["read_stored_decisions", "write_review_queue"]
