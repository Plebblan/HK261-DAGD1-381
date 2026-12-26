"""Stage e: resource map (``resources.json``).

Groups operations into resource types by collection path, gives every
operation its kind, target type and object reference (where the target
object's id travels: path, query, body or header), the snapshot pair (item
GET + collection GET) of each type and the candidate identity reads. A nested
collection is a type with a ``parent``. Ids in a query, header or body are
linked to the type they point to (``id_refs``). Inventory ``resources``
entries win for the operations they name. Operations that fit no rule are
listed as unmapped, never guessed. Deterministic: same spec and events give
the same bytes.
"""

from __future__ import annotations

import re
from typing import Any, Iterable, Mapping, Sequence

from src.spec.analyzer.id_refs import link_ids, words
from src.spec.analyzer.routes import TENANT_PARAM, classify_kind, is_param as _is_param, nested_collections, segments as _segments
from src.spec.loader import NormalizedOperation, NormalizedSpec

# Path segments that mark a read of the caller's own identity.
IDENTITY_SEGMENTS = frozenset({"me", "whoami", "self", "current-user", "current_user", "profile", "dashboard"})
# Names that carry an object id: id, uuid, *_id, *-id, camelCase *Id, *ID.
ID_NAME = re.compile(r"^(id|Id|ID|uuid|guid)$|[_-](id|ID|uuid|guid)$|[a-z0-9](Id|ID)$")
# Kind of an operation whose object id travels outside the path, by method.
OFF_PATH_KINDS = {"GET": "item_read", "PUT": "item_write", "PATCH": "item_write", "DELETE": "item_delete", "POST": "action"}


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


def _id_name(name: str) -> bool:
    """True for a parameter name that carries an object id and does not scope a tenant."""
    if TENANT_PARAM.match(name):
        return False
    return bool(ID_NAME.search(name))


def _off_path_inputs(op: NormalizedOperation) -> list[dict[str, Any]]:
    """Query and header parameters, and required top-level body fields of PUT/PATCH/DELETE: {name, in, pointer, required}."""
    out = []
    for param in op.parameters:
        if param.get("in") in {"query", "header"} and param.get("name"):
            out.append({"name": str(param["name"]), "in": param["in"], "pointer": None, "required": bool(param.get("required"))})
    if op.method.upper() in {"PUT", "PATCH", "DELETE"}:
        for media_type in sorted(((op.request_body or {}).get("content") or {})):
            schema = ((op.request_body or {})["content"][media_type] or {}).get("schema") or {}
            required = set(schema.get("required") or ()) if isinstance(schema, Mapping) else set()
            for name in sorted((schema.get("properties") or {}) if isinstance(schema, Mapping) else ()):
                out.append({"name": str(name), "in": "body", "pointer": f"/{name}", "required": name in required})
            break
    return out


def object_reference(op: NormalizedOperation, consumed: Mapping[str, set[str]], declared_ids: Iterable[str] = ()) -> tuple[dict[str, Any] | None, list[str], list[str]]:
    """(object_ref, target inputs, candidates) of an operation whose route does not end in its object's id.

    ``consumed`` maps each consumer parameter of this operation to the
    response leaves that feed it in ``deps.json``. The object reference is the
    single required input named in the inventory resource's ``id_params``,
    else the single required id-named input fed by an id leaf
    (``deps_consumer``), else the single required id-named input
    (``id_name``). Target inputs are every query or header parameter, required
    or not, that is id-named or fed by another operation (tenant-scoping names
    excluded): a GET with any of them has an object target even when no single
    reference is found.
    """
    inputs = _off_path_inputs(op)
    declared = set(declared_ids)
    targets = sorted({i["name"] for i in inputs if i["in"] in {"query", "header"} and not TENANT_PARAM.match(i["name"])
                      and (_id_name(i["name"]) or i["name"] in consumed)})
    required = [i for i in inputs if i["required"] and not TENANT_PARAM.match(i["name"])]
    rules = (
        ("inventory", [i for i in required if i["name"] in declared]),
        ("deps_consumer", [i for i in required if _id_name(i["name"]) and any(_id_name(leaf.rsplit(".", 1)[-1]) for leaf in consumed.get(i["name"], ()))]),
        ("id_name", [i for i in required if _id_name(i["name"])]),
    )
    for basis, found in rules:
        if len(found) == 1:
            ref = found[0]
            return {"name": ref["name"], "in": ref["in"], "pointer": ref["pointer"], "basis": basis}, targets, [ref["name"]]
        if len(found) > 1:
            return None, targets, sorted(i["name"] for i in found)
    return None, targets, []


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


def _nested_names(nested: Iterable[str], taken: set[str]) -> dict[str, str]:
    """Type name per nested collection: its last static segment, widened until no other type has it."""
    names: dict[str, str] = {}
    for route in sorted(nested):
        static = [part for part in _segments(route) if not _is_param(part)]
        options = ["-".join(static[-width:]) for width in range(1, len(static) + 1)]
        options += [f"{options[-1]}-{n}" for n in range(2, len(taken) + 3)]
        names[route] = next(option for option in options if option not in taken)
        taken = taken | {names[route]}
    return names


def _consumed(edges: Iterable[Any]) -> dict[str, dict[str, set[str]]]:
    """consumer op -> consumer param -> producer fields, over the edges that are not refuted."""
    out: dict[str, dict[str, set[str]]] = {}
    for edge in edges:
        get = edge.get if isinstance(edge, Mapping) else (lambda k, e=edge: getattr(e, k, None))
        if get("tier") == "refuted":
            continue
        out.setdefault(str(get("consumer_op")), {}).setdefault(str(get("consumer_param")), set()).add(str(get("producer_field")))
    return out


def _nested(spec: NormalizedSpec, declared: Mapping[str, str], inventory: Any) -> tuple[dict[str, Any], dict[str, str], dict[str, str]]:
    """(nested collections by route, declared type name by nested route, declared type name by collection).

    A path the tester assigned to a type other than its parent's counts as a
    nested collection too. A tenant parameter is a scope only when an actor
    has a tenant to fill it with.
    """
    actors = getattr(inventory, "actors", None)
    scopes = actors is None or any(getattr(a, "tenant", None) for a in actors.values())
    owners = {str(classify_kind(o.method, o.route_template)[1]): declared[o.operation_id] for o in spec.operations
              if o.operation_id in declared and classify_kind(o.method, o.route_template)[0] in ("create", "collection_read", "item_read")}
    named: dict[str, str] = {}
    for op in sorted(spec.operations, key=lambda o: o.operation_id):
        kind, collection, param = classify_kind(op.method, op.route_template)
        name = declared.get(op.operation_id)
        if name is None or param is None:
            continue
        if kind in ("action", "action_read"):
            parent = [part for part in _segments(collection or "") if not _is_param(part)][-1:]
            if op.method.upper() not in ("GET", "POST") or name == owners.get(str(collection)) or words(name) == words("".join(parent)):
                continue
            named.setdefault(op.route_template, name)
        elif collection and any(map(_is_param, _segments(collection))):
            named.setdefault(collection, name)
    routes = [(o.method, o.route_template) for o in spec.operations]
    found = nested_collections(routes, (r for r in named if not _is_param(_segments(r)[-1])), tenant_scopes=scopes)
    return found, {route: name for route, name in named.items() if route in found}, owners


def build_resources(spec: NormalizedSpec, events: Sequence[Any] = (), inventory: Any = None, edges: Iterable[Any] = ()) -> dict[str, Any]:
    """Build the ``resources.json`` artifact from the spec, imported events, inventory ``resources`` and ``deps.json`` edges."""
    edges = [edge if isinstance(edge, Mapping) else vars(edge) for edge in edges]
    consumed = _consumed(edges)
    declared_ids: dict[str, set[str]] = {}
    for decl in (getattr(inventory, "resources", None) or {}).values():
        for operation_id in decl.operations:
            declared_ids.setdefault(operation_id, set()).update(getattr(decl, "id_params", ()) or ())
    observed = {str(e.get("operation_id")) for e in events if isinstance(e, Mapping) and e.get("origin") == "import" and e.get("operation_id")}
    declared: dict[str, str] = {}
    for decl in (getattr(inventory, "resources", None) or {}).values():
        for operation_id in decl.operations:
            declared.setdefault(operation_id, decl.name)

    nested, nested_names, owners = _nested(spec, declared, inventory)
    rows = []
    refs: dict[str, tuple[dict[str, Any] | None, list[str], list[str]]] = {}
    for op in sorted(spec.operations, key=lambda o: (o.route_template, o.method.upper(), o.operation_id)):
        kind, collection, item_param = classify_kind(op.method, op.route_template, nested)
        if item_param is None:
            refs[op.operation_id] = object_reference(op, consumed.get(op.operation_id, {}), declared_ids.get(op.operation_id, ()))
            if refs[op.operation_id][0] is not None and op.route_template not in nested:
                kind = OFF_PATH_KINDS.get(op.method.upper(), "action")
        rows.append((op, kind, collection, item_param))
    type_of_collection = _type_names(c for _, _, c, _ in rows if c and c not in nested)
    type_of_collection.update(_nested_names(nested, set(type_of_collection.values())))
    type_of_collection.update(nested_names)

    types: dict[str, dict[str, Any]] = {}
    operations: dict[str, dict[str, Any]] = {}
    unmapped: list[str] = []
    identity_reads: list[str] = []
    unmapped_refs: list[dict[str, Any]] = []

    def entry_of(name: str, collection: str | None) -> dict[str, Any]:
        """The record of a type, created with its parent when its collection is nested."""
        own = nested.get(collection or "")
        above = own.parent_collection if own is not None else None
        parent = owners.get(above) or type_of_collection.get(above) if above else None
        return types.setdefault(name, {
            "collection_path": collection, "parent": parent, "parent_param": own.parent_param if parent else None,
            "creates": [], "item_reads": [], "collection_reads": [], "item_writes": [], "item_deletes": [],
            "actions": [], "fields": [], "enum_fields": [], "tenant_path_params": []})

    for op, kind, collection, item_param in rows:
        nested_read = op.route_template in nested and kind == "action_read"
        assigned = owners.get(str(collection)) if nested_read else declared.get(op.operation_id)
        name = assigned or (type_of_collection.get(collection) if collection else None)
        source = "inventory" if op.operation_id in declared else ("har" if op.operation_id in observed else "spec")
        parts = _segments(op.route_template)
        path_params = [part[1:-1] for part in parts if _is_param(part)]
        tenant_params = sorted(p for p in path_params if TENANT_PARAM.match(p))
        if op.method.upper() == "GET" and not path_params and _secured(op, spec) and parts and parts[-1].lower() in IDENTITY_SEGMENTS:
            identity_reads.append(op.operation_id)
        if name is None:
            unmapped.append(op.operation_id)
            continue
        if item_param is not None:
            object_ref = {"name": item_param, "in": "path", "pointer": None, "basis": "path_last_segment"}
            target_inputs: list[str] = []
        else:
            object_ref, target_inputs, candidates = refs[op.operation_id]
            if object_ref is None and (target_inputs or candidates):
                unmapped_refs.append({"operation_id": op.operation_id,
                                      "reason": "several_candidates" if len(candidates) > 1 else "no_single_id_input",
                                      "candidates": candidates or target_inputs})
        record = {
            "kind": kind,
            "type": name,
            "method": op.method.upper(),
            "route_template": op.route_template,
            "item_param": item_param,                   # alias of object_ref.name when the id is in the path
            "object_ref": object_ref,
            "target_inputs": target_inputs,
            "path_params": path_params,
            "tenant_path_params": tenant_params,
            "secured": _secured(op, spec),
            "source": source,
        }
        operations[op.operation_id] = record
        entry = entry_of(name, collection)
        bucket = {"create": "creates", "item_read": "item_reads", "collection_read": "collection_reads",
                  "item_write": "item_writes", "item_delete": "item_deletes"}.get(kind, "actions")
        entry[bucket].append(op.operation_id)
        if nested_read:
            entry_of(type_of_collection[op.route_template], op.route_template)["collection_reads"].append(op.operation_id)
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
    id_params = {decl.name: tuple(getattr(decl, "id_params", ()) or ()) for decl in (getattr(inventory, "resources", None) or {}).values()}
    linked, unlinked = link_ids(spec.operations, operations, types, id_params, edges)
    for operation_id, record in operations.items():
        record["id_refs"] = linked.get(operation_id, [])
    return {
        "types": dict(sorted(types.items())),
        "operations": dict(sorted(operations.items())),
        "identity_reads": sorted(identity_reads),
        "unmapped": sorted(unmapped),
        "unmapped_object_refs": sorted(unmapped_refs, key=lambda r: r["operation_id"]),
        "unlinked_ids": unlinked,
    }
