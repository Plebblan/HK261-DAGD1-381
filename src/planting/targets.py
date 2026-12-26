"""Which resource types can be planted, and how to recognise a created object in a response."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable, Iterator, Mapping

from src.common.hashing import keyed_hash

# Keys that commonly carry a tenant in a response object.
TENANT_FIELD = re.compile(r"(?i)^(tenant|tenant_?id|org|org_?id|organization_?id|organisation_?id|company_?id|workspace_?id|account_?id)$")
# Keys under which a list response wraps its entries.
_LIST_KEYS = ("items", "data", "results", "records", "entries", "content", "list")
_MAX_DEPTH = 4   # how many objects deep an id or an owner is looked for


@dataclass(frozen=True)
class PlantTarget:
    """One creatable type: its create operation and the reads that can show a new object."""

    resource: str                              # resource type name from resources.json
    create_op: str                             # operation that creates it
    collection_get: str | None                 # list read of the type; one of the two reads is always set
    item_get: str | None                       # item read of the type
    id_param: str | None                       # path parameter name of the item read
    tenant_path_params: tuple[str, ...] = ()   # create-path parameters filled with the creator's tenant
    parent: str | None = None                  # type of the object the new one is created under
    parent_param: str | None = None            # create-path parameter holding that object's id
    chain: tuple[str, ...] = ()                # create operations of the objects above it, outermost first
    source: str = "schema"                     # har_template | schema


@dataclass(frozen=True)
class SkippedTarget:
    """A create operation that is not planted, and why."""

    operation_id: str
    resource: str | None
    reason: str                                # needs_producer | not_observable | auth_operation | excluded


def _excluded(operation_id: str, record: Mapping[str, Any], excluded: Iterable[str]) -> bool:
    """True when the operation is named in ``excluded_operations``."""
    keys = {operation_id, f"{record['method']} {record['route_template']}"}
    return bool(keys & set(excluded))


def _parents(name: str, types: Mapping[str, Mapping[str, Any]]) -> list[str]:
    """Types a type is nested under, nearest first."""
    found: list[str] = []
    parent = (types.get(name) or {}).get("parent")
    while parent in types and parent != name and parent not in found:
        found.append(parent)
        parent = types[parent].get("parent")
    return found


def select_targets(resources: Mapping[str, Any], operations: Iterable[Mapping[str, Any]],
                   excluded: Iterable[str] = (), har_ops: Iterable[str] = ()) -> tuple[list[PlantTarget], list[SkippedTarget]]:
    """Creatable types, each after the type it is created under, then by (resource, operation).

    A create is a target when it is a business operation, its type has an item
    read or a list read that can show the new object, and every path parameter
    it has is a tenant or the id of an object above it that is a target too.
    Anything else is reported.
    """
    types = resources.get("types") or {}
    op_class = {o["operation_id"]: o.get("op_class", "business") for o in operations}
    records = resources.get("operations") or {}
    har = set(har_ops)
    targets: list[PlantTarget] = []
    skipped: list[SkippedTarget] = []
    for name, entry in sorted(types.items(), key=lambda item: (len(_parents(item[0], types)), item[0])):
        above = next((t for t in targets if t.resource == entry.get("parent")), None)
        for create_op in entry.get("creates") or ():
            record = records[create_op]
            if op_class.get(create_op) == "auth":
                skipped.append(SkippedTarget(create_op, name, "auth_operation"))
                continue
            if _excluded(create_op, record, excluded):
                skipped.append(SkippedTarget(create_op, name, "excluded"))
                continue
            ids = {types[t].get("parent_param") for t in (name, *_parents(name, types))} if above is not None else set()
            tenant_params = tuple(p for p in record.get("tenant_path_params") or () if p not in ids)
            if set(record.get("path_params") or ()) - set(tenant_params) - ids:
                skipped.append(SkippedTarget(create_op, name, "needs_producer"))
                continue
            pair = entry.get("snapshot_pair") or {}
            collection_get, item_get = pair.get("collection_get"), pair.get("item_get")
            if collection_get is None and item_get is None:
                skipped.append(SkippedTarget(create_op, name, "not_observable"))
                continue
            targets.append(PlantTarget(
                resource=name, create_op=create_op, collection_get=collection_get, item_get=item_get,
                id_param=records[item_get]["item_param"] if item_get else None,
                tenant_path_params=tenant_params, parent=above.resource if above else None,
                parent_param=entry.get("parent_param") if above else None, chain=(*above.chain, above.create_op) if above else (),
                source="har_template" if create_op in har else "schema",
            ))
    return targets, skipped


def list_entries(body: Any) -> list[Mapping[str, Any]]:
    """Object entries of a list response: a top-level array, or one under a common wrapper key."""
    if isinstance(body, list):
        return [item for item in body if isinstance(item, Mapping)]
    if isinstance(body, Mapping):
        for key in _LIST_KEYS:
            value = body.get(key)
            if isinstance(value, list):
                return [item for item in value if isinstance(item, Mapping)]
        for key in sorted(body):
            value = body[key]
            if isinstance(value, list) and value and all(isinstance(item, Mapping) for item in value):
                return list(value)
    return []


def _id_keys(id_param: str | None) -> list[str]:
    """Response keys that may hold an object's id, best first."""
    keys = [id_param] if id_param else []
    return [k for k in keys + ["id", "ID", "Id", "uuid", "_id"] if k]


def _id_values(node: Mapping[str, Any], id_param: str | None) -> list[str]:
    """Values of a node's id keys as text, best key first."""
    lowered = {str(k).lower(): v for k, v in node.items()}
    values = [node.get(key, lowered.get(key.lower())) for key in _id_keys(id_param)]
    return [str(v) for v in values if isinstance(v, (str, int)) and not isinstance(v, bool) and str(v)]


def nodes(body: Any) -> Iterator[tuple[str, Mapping[str, Any]]]:
    """(dotted path, object) of a body and the objects nested in it, shallowest first; lists are not entered."""
    level = [("", body)] if isinstance(body, Mapping) else []
    for _ in range(_MAX_DEPTH):
        yield from level
        level = [(f"{path}.{key}" if path else str(key), node[key])
                 for path, node in level for key in sorted(node, key=str) if isinstance(node[key], Mapping)]


def object_id(body: Any, id_param: str | None, headers: Mapping[str, str] | None = None,
              sent: Any = None) -> str | None:
    """Id of a created object from its create response.

    Looked for in the reply (or its ``data``), then in the value the request
    itself sent for ``id_param`` (some APIs let the client name the object),
    the Location header, and last in the objects nested in the reply.
    """
    top = body.get("data") if isinstance(body, Mapping) and isinstance(body.get("data"), Mapping) else body
    found = _id_values(top, id_param) if isinstance(top, Mapping) else []
    named = sent.get(id_param) if isinstance(sent, Mapping) and id_param else None
    if isinstance(named, (str, int)) and not isinstance(named, bool) and str(named) and not (isinstance(top, Mapping) and id_param in top):
        return str(named)
    if found:
        return found[0]
    location = (headers or {}).get("location")
    if location:
        return location.rstrip("/").rsplit("/", 1)[-1] or None
    return next((values[0] for _, node in nodes(body) if (values := _id_values(node, id_param))), None)


def locate(body: Any, object_id_value: str, id_param: str | None) -> tuple[str, Mapping[str, Any]] | None:
    """(dotted path, node) of the shallowest object in a reply whose id is ``object_id_value``."""
    return next(((path, node) for path, node in nodes(body) if object_id_value in _id_values(node, id_param)), None)


def find_entry(entries: Iterable[Mapping[str, Any]], object_id_value: str, id_param: str | None) -> Mapping[str, Any] | None:
    """The list entry whose id equals ``object_id_value``."""
    return next((entry for entry in entries if object_id_value in _id_values(entry, id_param)), None)


def owner_fields(obj: Mapping[str, Any], identifiers: Iterable[Any]) -> list[str]:
    """Dotted paths of an object whose value is one of the creator's identifiers, shallowest first."""
    wanted = {str(v) for v in identifiers}
    return [f"{path}.{key}" if path else str(key)
            for path, node in nodes(obj) for key in sorted(node, key=str)
            if isinstance(node[key], (str, int)) and not isinstance(node[key], bool) and str(node[key]) in wanted]


def owner_field(obj: Mapping[str, Any], identifiers: Iterable[Any]) -> str | None:
    """The shallowest field whose value is one of the creator's identifiers."""
    return next(iter(owner_fields(obj, identifiers)), None)


def scalar_hashes(obj: Mapping[str, Any], key: bytes) -> dict[str, str]:
    """Keyed hash of every scalar of an object and the objects nested in it, by dotted path; booleans are left out."""
    return {f"{path}.{name}" if path else str(name): keyed_hash(node[name], key)
            for path, node in nodes(obj) for name in sorted(node, key=str)
            if isinstance(node[name], (str, int, float)) and not isinstance(node[name], bool)}


def tenant_field(obj: Mapping[str, Any], creator_tenant: str | None) -> tuple[str | None, str | None]:
    """(key, value) of the object's tenant: a tenant-named key, else a key equal to the creator's tenant."""
    named = [(str(key), str(obj[key])) for key in sorted(obj, key=str)
             if TENANT_FIELD.match(str(key)) and isinstance(obj[key], (str, int)) and not isinstance(obj[key], bool)]
    if named:
        return next((pair for pair in named if pair[1] == creator_tenant), named[0])
    if creator_tenant:
        for key in sorted(obj, key=str):
            if isinstance(obj[key], str) and obj[key] == creator_tenant:
                return str(key), creator_tenant
    return None, None
