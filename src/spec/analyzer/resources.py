"""Stage e: resource map (``resources.json``).

Groups operations into resource types by collection path, gives every
operation its kind and target type, the snapshot pair (item GET + collection
GET) of each type and the candidate identity reads. Inventory ``resources``
entries win for the operations they name. Operations that fit no rule are
listed as unmapped, never guessed. Deterministic: same spec and events give
the same bytes.
"""

from __future__ import annotations

import re
from typing import Any, Iterable, Mapping, Sequence

from src.spec.loader import NormalizedOperation, NormalizedSpec

# Path segments that mark a read of the caller's own identity.
IDENTITY_SEGMENTS = frozenset({"me", "whoami", "self", "current-user", "current_user", "profile", "dashboard"})
# Parameter names that scope a path to a tenant.
TENANT_PARAM = re.compile(r"(?i)^(tenant|org|organization|organisation|company|workspace|account)(_?id)?$")
_PARAM = re.compile(r"^\{[^}]+\}$")


def _segments(route: str) -> list[str]:
    """Non-empty path segments of a route template."""
    return [part for part in route.split("/") if part]


def _is_param(segment: str) -> bool:
    """True for a ``{name}`` template segment."""
    return bool(_PARAM.match(segment))


def _secured(op: NormalizedOperation, spec: NormalizedSpec) -> bool:
    """True when the operation, or the document for it, declares a security requirement."""
    security = op.security if op.security is not None else spec.security
    return bool(security) and any(bool(item) for item in security)


def _success_schema(op: NormalizedOperation) -> dict[str, Any]:
    """JSON schema of the first 2xx response, or {}."""
    for status in sorted(op.response_schemas):
        if str(status).startswith("2"):
            media = op.response_schemas[status] or {}
            for media_type in sorted(media):
                if "json" in media_type:
                    return media[media_type] or {}
    return {}


def _object_schema(schema: Mapping[str, Any]) -> Mapping[str, Any]:
    """The object schema of a response, unwrapping one array level."""
    if schema.get("type") == "array" and isinstance(schema.get("items"), Mapping):
        return schema["items"]
    return schema


def _enum_fields(schema: Mapping[str, Any]) -> list[str]:
    """Top-level property names whose schema is an enum or a boolean."""
    props = _object_schema(schema).get("properties") or {}
    return sorted(name for name, node in props.items()
                  if isinstance(node, Mapping) and (node.get("enum") or node.get("type") == "boolean"))


def classify_kind(method: str, route: str) -> tuple[str, str | None, str | None]:
    """(kind, collection path, item parameter) of one operation from its method and route.

    A path ending in a parameter addresses an item; a static segment after an
    item parameter is an action on that item; anything else is the collection.
    """
    method = method.upper()
    parts = _segments(route)
    if not parts:
        return "action", None, None
    if _is_param(parts[-1]):
        collection = "/" + "/".join(parts[:-1])
        param = parts[-1][1:-1]
        kind = {"GET": "item_read", "PUT": "item_write", "PATCH": "item_write", "DELETE": "item_delete"}.get(method, "action")
        return kind, collection, param
    params = [index for index, part in enumerate(parts) if _is_param(part)]
    if params and params[-1] < len(parts) - 1:
        last = params[-1]
        while last > 0 and _is_param(parts[last - 1]):
            last -= 1
        collection = "/" + "/".join(parts[:last])
        if method == "GET":
            return "action_read", collection, parts[last][1:-1]
        return "action", collection, parts[last][1:-1]
    collection = "/" + "/".join(parts)
    if method == "GET":
        return "collection_read", collection, None
    if method == "POST":
        return "create", collection, None
    return "action", collection, None


def _type_names(collections: Iterable[str]) -> dict[str, str]:
    """Readable unique type name per collection path: the last static segment, widened on collisions."""
    paths = sorted(set(collections))
    static = {path: [seg for seg in _segments(path) if not _is_param(seg)] for path in paths}
    width = {path: 1 for path in paths}
    while True:
        names: dict[str, list[str]] = {}
        for path in paths:
            segs = static[path] or ["root"]
            names.setdefault("-".join(segs[-width[path]:]), []).append(path)
        clashes = [group for group in names.values() if len(group) > 1]
        if not clashes:
            return {path: name for name, group in names.items() for path in group}
        progressed = False
        for group in clashes:
            for path in group:
                if width[path] < len(static[path]):
                    width[path] += 1
                    progressed = True
        if not progressed:
            result = {}
            for name, group in sorted(names.items()):
                for index, path in enumerate(group):
                    result[path] = name if index == 0 else f"{name}-{index + 1}"
            return result


def build_resources(spec: NormalizedSpec, events: Sequence[Any] = (), inventory: Any = None) -> dict[str, Any]:
    """Build the ``resources.json`` artifact from the spec, imported events and inventory ``resources``."""
    observed = {str(e.get("operation_id")) for e in events if isinstance(e, Mapping) and e.get("origin") == "import" and e.get("operation_id")}
    declared: dict[str, str] = {}
    for decl in (getattr(inventory, "resources", None) or {}).values():
        for operation_id in decl.operations:
            declared.setdefault(operation_id, decl.name)

    rows = []
    for op in sorted(spec.operations, key=lambda o: (o.route_template, o.method.upper(), o.operation_id)):
        kind, collection, item_param = classify_kind(op.method, op.route_template)
        rows.append((op, kind, collection, item_param))
    type_of_collection = _type_names(c for _, _, c, _ in rows if c)

    types: dict[str, dict[str, Any]] = {}
    operations: dict[str, dict[str, Any]] = {}
    unmapped: list[str] = []
    identity_reads: list[str] = []
    for op, kind, collection, item_param in rows:
        name = declared.get(op.operation_id) or (type_of_collection.get(collection) if collection else None)
        source = "inventory" if op.operation_id in declared else ("har" if op.operation_id in observed else "spec")
        parts = _segments(op.route_template)
        path_params = [part[1:-1] for part in parts if _is_param(part)]
        tenant_params = sorted(p for p in path_params if TENANT_PARAM.match(p))
        if op.method.upper() == "GET" and not path_params and _secured(op, spec) and parts and parts[-1].lower() in IDENTITY_SEGMENTS:
            identity_reads.append(op.operation_id)
        if name is None:
            unmapped.append(op.operation_id)
            continue
        record = {
            "kind": kind,
            "type": name,
            "method": op.method.upper(),
            "route_template": op.route_template,
            "item_param": item_param,
            "path_params": path_params,
            "tenant_path_params": tenant_params,
            "secured": _secured(op, spec),
            "source": source,
        }
        operations[op.operation_id] = record
        entry = types.setdefault(name, {"collection_path": collection, "creates": [], "item_reads": [],
                                        "collection_reads": [], "item_writes": [], "item_deletes": [],
                                        "actions": [], "fields": [], "enum_fields": [], "tenant_path_params": []})
        bucket = {"create": "creates", "item_read": "item_reads", "collection_read": "collection_reads",
                  "item_write": "item_writes", "item_delete": "item_deletes"}.get(kind, "actions")
        entry[bucket].append(op.operation_id)
        entry["tenant_path_params"] = sorted(set(entry["tenant_path_params"]) | set(tenant_params))
        if kind == "item_read":
            schema = _object_schema(_success_schema(op))
            entry["fields"] = sorted(set(entry["fields"]) | set((schema.get("properties") or {}).keys()))
            entry["enum_fields"] = sorted(set(entry["enum_fields"]) | set(_enum_fields(schema)))

    for name, entry in types.items():
        item_get = next((o for o in entry["item_reads"] if operations[o]["route_template"].rsplit("/", 1)[0] == entry["collection_path"]), None)
        list_get = next((o for o in entry["collection_reads"] if operations[o]["route_template"] == entry["collection_path"]), None)
        entry["snapshot_pair"] = {"item_get": item_get, "collection_get": list_get}
        for key in ("creates", "item_reads", "collection_reads", "item_writes", "item_deletes", "actions"):
            entry[key] = sorted(entry[key])
    return {
        "types": dict(sorted(types.items())),
        "operations": dict(sorted(operations.items())),
        "identity_reads": sorted(identity_reads),
        "unmapped": sorted(unmapped),
    }
