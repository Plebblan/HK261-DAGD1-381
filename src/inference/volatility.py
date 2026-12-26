"""Did a GET change anything? Two replies and two list snapshots compared, without traffic.

Fields that must not move between two identical reads are *stable*: the
values sent at creation, the object's id, and its owner, tenant and state
fields. Any other difference between the replies is volatile and masked.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from src.inference.send_policy import RESTRICTIVENESS
from src.session import leaves


@dataclass(frozen=True)
class StableFields:
    """The fields of one object that a read may never change."""

    created: frozenset[str] = frozenset()      # exact paths, inside the object, of the id and the values sent at creation
    parties: frozenset[str] = frozenset()      # owner and tenant fields
    states: frozenset[str] = frozenset()       # state-like fields (enum or boolean)

    def effect_of(self, path: str) -> str | None:
        """Tag a change of ``path`` stands for, or None when the path is not stable."""
        parts = {part.replace("[]", "") for part in path.split(".")}

        def named(names: frozenset[str]) -> bool:
            return any(name in parts or path == name or path.endswith(f".{name}") for name in names)

        if named(self.parties):
            return "terminal_planted"
        if named(self.states):
            return "advance"
        return "mutate" if path in self.created else None

    def under(self, prefix: str) -> "StableFields":
        """The same fields, for a reply that nests the object under ``prefix``."""
        return StableFields(frozenset(f"{prefix}.{path}" for path in self.created), self.parties, self.states) if prefix else self


@dataclass(frozen=True)
class ReadComparison:
    """What two reads of the same object showed."""

    masked: tuple[str, ...]                    # volatile paths
    changed: tuple[str, ...]                   # stable paths that differ
    same_shape: bool                           # both replies have the same paths
    effect: str | None                         # most restrictive tag of the changed stable paths


def leaf_map(body: Any) -> dict[str, Any]:
    """Leaf path -> values; repeated list paths keep their values in order."""
    result: dict[str, Any] = {}
    for path, value in leaves(body):
        result.setdefault(path, []).append(value)
    return result


def differing(left: Any, right: Any) -> set[str]:
    """Paths whose values differ between two leaf maps (``*`` when either is not a map)."""
    if not (isinstance(left, Mapping) and isinstance(right, Mapping)):
        return set() if left == right else {"*"}
    return {path for path in set(left) | set(right) if left.get(path) != right.get(path)}


def most_restrictive(tags: Iterable[str | None]) -> str | None:
    """The most restrictive of several tags, or None when there is none."""
    return max((tag for tag in tags if tag), key=RESTRICTIVENESS.index, default=None)


def compare_reads(first: Any, second: Any, stable: StableFields) -> ReadComparison:
    """Compare two replies to the same GET."""
    a, b = leaf_map(first), leaf_map(second)
    # A path missing from one reply is a difference in shape, not a changed value.
    effects = {path: stable.effect_of(path) for path in differing(a, b) if path in a and path in b}
    changed = sorted(path for path, effect in effects.items() if effect)
    return ReadComparison(
        masked=tuple(sorted(differing(a, b) - set(changed))), changed=tuple(changed),
        same_shape=set(a) == set(b), effect=most_restrictive(effects.values()),
    )


def snapshot_noise(before: Mapping[str, Any], after: Mapping[str, Any]) -> dict[str, set[str]]:
    """Per type: list fields that differ between two snapshots with nothing in between."""
    return {resource: set().union(*(differing(before[resource]["content"][i], after[resource]["content"][i])
                                    for i in set(before[resource]["content"]) & set(after[resource]["content"])))
            for resource in set(before) & set(after)}


def list_effect(before: Mapping[str, Any], after: Mapping[str, Any], *, own: tuple[str, str] | None = None,
                ignored: Mapping[str, set[str]] | None = None, stable: StableFields = StableFields()) -> str | None:
    """Tag implied by a change between two list snapshots, or None when nothing changed.

    ``own`` is the (type, id) of the object the request was about: losing only
    that object is ``terminal_planted``, and a change to any other object is
    ``terminal``. Without ``own`` a lost entry is ``terminal`` and a changed one
    ``mutate``. ``ignored`` holds, per type, list fields that change by themselves.
    """
    found: list[str | None] = []
    for resource in sorted(set(before) & set(after)):
        b, a = before[resource], after[resource]
        mine = {own[1]} if own is not None and own[0] == resource else set()
        lost = set(b["planted_ids"]) - set(a["planted_ids"])
        if lost - mine or b["count"] - a["count"] > len(lost):
            return "terminal"
        if lost:
            found.append("terminal_planted")
        if a["count"] > b["count"] - len(lost):
            found.append("create")
        for object_id in sorted(set(b["content"]) & set(a["content"])):
            changed = differing(b["content"][object_id], a["content"][object_id]) - set((ignored or {}).get(resource, ()))
            if not changed:
                continue
            if own is not None and object_id not in mine:
                return "terminal"
            found.append(most_restrictive(stable.effect_of(path) for path in changed) or "mutate")
    return most_restrictive(found)
