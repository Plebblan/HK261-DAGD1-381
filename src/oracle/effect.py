"""E1 evidence for a read: does the test actor's response carry the target's data?

Tier 1: after masking volatile paths, the response equals the owner's
baseline. Tier 2: the response holds a distinctive leaf of the baseline: one
outside the type's public projection, not volatile, not redacted, and not
shared with the other planted objects of the type. A tier 1 match that holds
nothing but public fields is flagged ``public_only``. A boolean or an enum
value never counts alone, nor does the requested object id echoed back; the
run tag counts first when it qualifies.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping

from src.session.manager import leaves

REDACTED = "[REDACTED]"


@dataclass(frozen=True)
class E1Result:
    """Outcome of the E1 comparison."""

    found: bool                                         # target data is in the response
    tier: int | None = None                             # 1 masked equality, 2 distinctive leaf
    leaves: tuple[str, ...] = ()                        # leaf paths that carried the data
    run_tag_hit: bool = False                           # the run tag was one of them
    public_only: bool = False                           # tier 1 match in which every field is public
    diff: dict[str, Any] = field(default_factory=dict)  # leaf paths only in the baseline / only in the response / differing


def _root(path: str) -> str:
    """Top-level key of a leaf path."""
    return path.split(".")[0].split("[")[0]


def masked_leaves(body: Any, masked_paths: Iterable[str]) -> dict[str, list[Any]]:
    """Leaf path -> values of a body, without the masked paths."""
    masked = set(masked_paths)
    result: dict[str, list[Any]] = {}
    for path, value in leaves(body):
        if path not in masked:
            result.setdefault(path, []).append(value)
    return result


def body_diff(baseline: Mapping[str, list[Any]], response: Mapping[str, list[Any]]) -> dict[str, Any]:
    """Leaf paths present only on one side, and paths whose values differ."""
    return {"only_baseline": sorted(set(baseline) - set(response)),
            "only_response": sorted(set(response) - set(baseline)),
            "differing": sorted(p for p in set(baseline) & set(response) if baseline[p] != response[p])}


def evaluate(*, baseline_body: Any, response_body: Any, masked_paths: Iterable[str] = (),
             public_keys: Iterable[str] = (), enum_fields: Iterable[str] = (), run_tag: str | None = None,
             object_id: str | None = None,
             shared_with_others: Callable[[str, Any], bool] = lambda path, value: False) -> E1Result:
    """E1 tiers for one attack response against the owner's baseline.

    ``shared_with_others(path, value)`` tells whether another planted object
    of the type has the same value at that path.
    """
    masked = list(masked_paths)
    base = masked_leaves(baseline_body, masked)
    resp = masked_leaves(response_body, masked)
    diff = body_diff(base, resp)
    public = set(public_keys)
    if base and base == resp:
        return E1Result(True, 1, tuple(sorted(base)), run_tag is not None and any(run_tag in map(str, v) for v in base.values()),
                        public_only=all(_root(path) in public for path in base), diff=diff)
    enums = set(enum_fields)
    hits: list[str] = []
    tag_hit = False
    for path in sorted(set(base) & set(resp)):
        if _root(path) in public or _root(path) in enums:
            continue
        common = [v for v in resp[path] if v in base[path]]
        for value in common:
            if value is None or isinstance(value, bool) or value in (REDACTED, "") or (object_id is not None and str(value) == object_id):
                continue
            if shared_with_others(path, value):
                continue
            hits.append(path)
            if run_tag is not None and run_tag in str(value):
                tag_hit = True
            break
    if not hits:
        return E1Result(False, diff=diff)
    if tag_hit:
        hits.sort(key=lambda p: run_tag not in "".join(map(str, resp[p])))
    return E1Result(True, 2, tuple(hits), tag_hit, diff=diff)
