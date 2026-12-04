"""Map an observed (method, path) to a spec operation by template match."""
from __future__ import annotations

from typing import Any, Iterable


def _segments(path: str) -> list[str]:
    stripped = path.split("?", 1)[0]
    if len(stripped) > 1:
        stripped = stripped.rstrip("/")
    return stripped.split("/")


def _is_param(segment: str) -> bool:
    return len(segment) > 2 and segment.startswith("{") and segment.endswith("}")


class OperationMatcher:
    """Template matcher over objects with ``operation_id``, ``method``, ``route_template``.

    Parameter segments match exactly one non-empty segment. The candidate with
    the most literal segments wins (``/tickets/search`` beats ``/tickets/{id}``).
    A tie between different operations is reported as ambiguous, never guessed.
    """

    def __init__(self, operations: Iterable[Any]) -> None:
        self._by_method: dict[str, list[tuple[list[str], int, str]]] = {}
        for op in operations:
            segs = _segments(op.route_template)
            literal = sum(not _is_param(s) for s in segs)
            self._by_method.setdefault(op.method.upper(), []).append((segs, literal, op.operation_id))

    def match(self, method: str, path: str) -> tuple[str | None, bool]:
        """Return (operation_id or None, ambiguous)."""
        actual = _segments(path)
        best = -1
        winners: set[str] = set()
        for segs, literal, op_id in self._by_method.get(method.upper(), []):
            if len(segs) != len(actual):
                continue
            if all(_is_param(t) and a or t == a for t, a in zip(segs, actual)):
                if literal > best:
                    best, winners = literal, {op_id}
                elif literal == best:
                    winners.add(op_id)
        if len(winners) == 1:
            return next(iter(winners)), False
        return None, len(winners) > 1
