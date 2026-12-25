"""Which resource types can be planted, and how to recognise a planted object in a response."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping

# Keys that commonly carry a tenant in a response object.
TENANT_FIELD = re.compile(r"(?i)^(tenant|tenant_?id|org|org_?id|organization_?id|organisation_?id|company_?id|workspace_?id|account_?id)$")
# Keys under which a list response wraps its entries.
_LIST_KEYS = ("items", "data", "results", "records", "entries", "content", "list")


@dataclass(frozen=True)
class PlantTarget:
    """One creatable type: its create operation and the reads that find a new object."""

    resource: str                              # resource type name from resources.json
    create_op: str                             # operation that creates it
    collection_get: str | None                 # list read used to find a new object
    item_get: str | None                       # item read of the type
    id_param: str | None                       # path parameter name of the item read
    tenant_path_params: tuple[str, ...] = ()   # create-path parameters filled with the creator's tenant
    chain: tuple[str, ...] = ()                # producers run first; always empty in this build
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


def select_targets(resources: Mapping[str, Any], operations: Iterable[Mapping[str, Any]],
                   excluded: Iterable[str] = (), har_ops: Iterable[str] = ()) -> tuple[list[PlantTarget], list[SkippedTarget]]:
    """Creatable types, sorted by (resource, operation).

    A create is a target when it is a business operation, every path parameter
    it has is a tenant parameter (no producer chains), and its type has a
    collection read to find the new object. Anything else is reported.
    """
    op_class = {o["operation_id"]: o.get("op_class", "business") for o in operations}
    records = resources.get("operations") or {}
    har = set(har_ops)
    targets: list[PlantTarget] = []
    skipped: list[SkippedTarget] = []
    for name, entry in sorted((resources.get("types") or {}).items()):
        for create_op in entry.get("creates") or ():
            record = records[create_op]
            if op_class.get(create_op) == "auth":
                skipped.append(SkippedTarget(create_op, name, "auth_operation"))
                continue
            if _excluded(create_op, record, excluded):
                skipped.append(SkippedTarget(create_op, name, "excluded"))
                continue
            tenant_params = tuple(record.get("tenant_path_params") or ())
            if set(record.get("path_params") or ()) - set(tenant_params):
                skipped.append(SkippedTarget(create_op, name, "needs_producer"))
                continue
            pair = entry.get("snapshot_pair") or {}
            collection_get = pair.get("collection_get")
            if collection_get is None:
                skipped.append(SkippedTarget(create_op, name, "not_observable"))
                continue
            item_get = pair.get("item_get")
            targets.append(PlantTarget(
                resource=name, create_op=create_op, collection_get=collection_get, item_get=item_get,
                id_param=records[item_get]["item_param"] if item_get else None,
                tenant_path_params=tenant_params, source="har_template" if create_op in har else "schema",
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


def object_id(body: Any, id_param: str | None, headers: Mapping[str, str] | None = None) -> str | None:
    """Id of a created object from its create response (a body key, else the Location header)."""
    node = body.get("data") if isinstance(body, Mapping) and isinstance(body.get("data"), Mapping) else body
    if isinstance(node, Mapping):
        lowered = {str(k).lower(): v for k, v in node.items()}
        for key in _id_keys(id_param):
            value = node.get(key, lowered.get(key.lower()))
            if isinstance(value, (str, int)) and not isinstance(value, bool) and str(value):
                return str(value)
    location = (headers or {}).get("location")
    if location:
        return location.rstrip("/").rsplit("/", 1)[-1] or None
    return None


def find_entry(entries: Iterable[Mapping[str, Any]], object_id_value: str, id_param: str | None) -> Mapping[str, Any] | None:
    """The list entry whose id equals ``object_id_value``."""
    for entry in entries:
        lowered = {str(k).lower(): v for k, v in entry.items()}
        for key in _id_keys(id_param):
            value = entry.get(key, lowered.get(key.lower()))
            if value is not None and str(value) == object_id_value:
                return entry
    return None


def owner_field(obj: Mapping[str, Any], identifiers: Iterable[Any]) -> str | None:
    """First top-level key whose value is one of the creator's identifiers."""
    wanted = {str(v) for v in identifiers}
    for key in sorted(obj, key=str):
        value = obj[key]
        if isinstance(value, (str, int)) and not isinstance(value, bool) and str(value) in wanted:
            return str(key)
    return None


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
