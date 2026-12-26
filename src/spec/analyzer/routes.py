"""What a route template says about an operation: its kind, its collection, and whether a nested path is its own collection."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable, Mapping

# Parameter names that scope a path to a tenant.
TENANT_PARAM = re.compile(r"(?i)^(tenant|org|organization|organisation|company|workspace|account)(_?id)?$")
_PARAM = re.compile(r"^\{[^}]+\}$")
# Kind of an operation on one item, by method.
_ITEM_KINDS = {"GET": "item_read", "PUT": "item_write", "PATCH": "item_write", "DELETE": "item_delete"}


@dataclass(frozen=True)
class NestedCollection:
    """A collection whose path continues after a path parameter."""

    route: str                                 # path of the collection
    parent_collection: str | None              # collection of the object it hangs under; None when only a tenant scopes it
    parent_param: str | None                   # path parameter holding that object's id


def segments(route: str) -> list[str]:
    """Non-empty path segments of a route template."""
    return [part for part in route.split("/") if part]


def is_param(segment: str) -> bool:
    """True for a ``{name}`` template segment."""
    return bool(_PARAM.match(segment))


def classify_kind(method: str, route: str, nested: Mapping[str, NestedCollection] | None = None) -> tuple[str, str | None, str | None]:
    """(kind, collection path, item parameter) of one operation from its method and route.

    A path ending in a parameter addresses an item; a static segment after an
    item parameter is an action on that item; anything else is the collection.
    A path in ``nested`` is a collection too: a POST on it creates. Its list
    read stays a read of the parent item, whose id is the one it carries.
    """
    method = method.upper()
    parts = segments(route)
    if not parts:
        return "action", None, None
    if is_param(parts[-1]):
        return _ITEM_KINDS.get(method, "action"), "/" + "/".join(parts[:-1]), parts[-1][1:-1]
    own = (nested or {}).get(route)
    params = [index for index, part in enumerate(parts) if is_param(part)]
    if params and (own is None or (own.parent_param is not None and method != "POST")):
        last = params[-1]
        while last > 0 and is_param(parts[last - 1]):
            last -= 1
        return "action_read" if method == "GET" else "action", "/" + "/".join(parts[:last]), parts[last][1:-1]
    return {"GET": "collection_read", "POST": "create"}.get(method, "action"), "/" + "/".join(parts), None


def nested_collections(routes: Iterable[tuple[str, str]], declared: Iterable[str] = (), *, tenant_scopes: bool = True) -> dict[str, NestedCollection]:
    """The nested paths that hold objects of their own, from (method, route) pairs.

    A path counts when it can be both created on and listed (POST and GET), or
    when a longer path continues it with a parameter, which is then the child's
    id. ``declared`` names further paths the tester declared as types. When
    ``tenant_scopes`` is set, a tenant parameter is a scope and not a parent.
    """
    methods: dict[str, set[str]] = {}
    for method, route in routes:
        methods.setdefault(route, set()).add(method.upper())
    declared = set(declared)
    continued = {"/" + "/".join(parts[:index]) for parts in map(segments, methods) for index, part in enumerate(parts) if is_param(part)}
    found = {}
    for route, seen in sorted(methods.items()):
        parts = segments(route)
        if not any(map(is_param, parts)) or is_param(parts[-1]):
            continue
        if not ({"GET", "POST"} <= seen or route in continued or route in declared):
            continue
        _, collection, param = classify_kind("GET", route)
        scope = tenant_scopes and bool(TENANT_PARAM.match(str(param)))
        found[route] = NestedCollection(route, None if scope else collection, None if scope else param)
    return found
