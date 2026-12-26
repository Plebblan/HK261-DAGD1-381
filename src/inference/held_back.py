"""Why an operation was not tried by the infer stage, one reason per operation."""

from __future__ import annotations

from collections import Counter
from typing import Any, Iterable, Mapping


def object_in_path(record: Mapping[str, Any]) -> bool:
    """True when the operation's object id is in its path."""
    return bool(record.get("item_param")) and (record.get("object_ref") or {}).get("in", "path") == "path"


def held_back(operations: Iterable[Any], records: Mapping[str, Mapping[str, Any]], *, done: Iterable[str], excluded: Iterable[str],
              auth: Iterable[str], read_only: bool, sendable: Iterable[str], unreached: Mapping[str, str],
              creatable: Iterable[str]) -> list[dict[str, str]]:
    """``{operation_id, method, route, reason}`` of every spec operation that is not in ``done``.

    ``records`` are the operations S2 assigned to a type, ``sendable`` the GETs
    without an object target that may be sent, ``unreached`` the reason per
    operation the run did not get to, and ``creatable`` the types for which the
    stage could create an object. The first reason that applies is given.
    """
    done, excluded, auth = set(done), set(excluded), set(auth)
    sendable, creatable = set(sendable), set(creatable)

    def reason(op: Any) -> str:
        keys = {op.operation_id, f"{op.method.upper()} {op.route_template}"}
        record = records.get(op.operation_id)
        is_get = op.method.upper() == "GET"
        if keys & excluded:
            return "excluded"
        if keys & auth:
            return "auth_operation"
        if record is None:
            return "unmapped"
        if read_only and (not is_get or object_in_path(record)):
            return "read_only_mode"
        if not is_get:
            return "writes_not_classified"
        if not object_in_path(record):
            if record.get("object_ref") or record.get("target_inputs"):
                return "object_ref_not_fillable"
            if op.operation_id not in sendable:
                return "risky_name"
        if op.operation_id in unreached:
            return unreached[op.operation_id]
        if object_in_path(record) and record["type"] not in creatable:
            return "no_own_object"
        return "needs_other_ids"

    return [{"operation_id": op.operation_id, "method": op.method.upper(), "route": op.route_template, "reason": reason(op)}
            for op in sorted(operations, key=lambda o: o.operation_id) if op.operation_id not in done]


def by_reason(entries: Iterable[Mapping[str, str]]) -> dict[str, int]:
    """Number of held-back operations per reason, most frequent first."""
    return dict(sorted(Counter(e["reason"] for e in entries).items(), key=lambda kv: (-kv[1], kv[0])))
