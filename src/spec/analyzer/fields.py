"""Stage b: schema and observation signals for resource fields."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Sequence, Mapping

from src.spec.loader import NormalizedSpec

# Field-name patterns per signal; "*" matches any run of characters.
# Frozen on the development apps: do not tune them against held-out apps.
FROZEN_PATTERNS = {
    "ownership": ("*admin*", "*role*", "*tenant*", "*owner*", "*user_id*", "*userid*"),
    "sensitive": ("price", "balance", "status", "verified", "discount*", "*_internal"),
}
_MAX_DEPTH = 32   # deepest schema or body nesting walked


@dataclass(frozen=True)
class FieldClassification:
    """Classification of a single resource field with supporting signals."""

    resource: str                            # resource type of the operation that carries the field, or "unmapped" if unknown
    field_name: str                          # dotted field path
    classification: str                      # user_writable | server_controlled | ownership_bearing | sensitive_candidate
    signals: tuple[str, ...] = ()            # names of the signals that fired, sorted
    confidence: float = 0.0                  # min(1, signals / 3)
    metadata: dict[str, Any] = field(default_factory=dict)


def _schema_fields(schema: Any, prefix: str = "", depth: int = 0) -> list[tuple[str, dict[str, Any]]]:
    """(dotted path, property schema) of every property of a schema, array items flattened."""
    if depth >= _MAX_DEPTH or not isinstance(schema, dict):
        return []
    out = []
    if schema.get("type") == "array" or "items" in schema:
        out.extend(_schema_fields(schema.get("items"), prefix, depth + 1))
    props = schema.get("properties", {})
    if isinstance(props, dict):
        for key in sorted(props):
            child = props[key]
            path = f"{prefix}.{key}" if prefix else str(key)
            if isinstance(child, dict):
                out.append((path, child))
                out.extend(_schema_fields(child, path, depth + 1))
    return out


def _request_schemas(op: Any) -> list[dict[str, Any]]:
    """Request body schemas of an operation, one per media type."""
    out = []
    body = op.request_body or {}
    for media_type in sorted(body.get("content", {})):
        media = body["content"][media_type]
        if isinstance(media, dict) and isinstance(media.get("schema"), dict):
            out.append(media["schema"])
    return out


def _response_schemas(op: Any) -> list[dict[str, Any]]:
    """Response schemas of an operation, over every status and media type."""
    out = []
    for status in sorted(op.response_schemas):
        for media in sorted(op.response_schemas[status]):
            schema = op.response_schemas[status][media]
            if isinstance(schema, dict):
                out.append(schema)
    return out


def _is_write(op: Any) -> bool:
    """Can the operation set fields from a request body?"""
    return op.method.upper() in {"POST", "PUT", "PATCH"}


def _events(events: Sequence[Any]) -> list[dict[str, Any]]:
    """The imported events, as plain dicts."""
    result = []
    for event in events:
        row = dict(event) if isinstance(event, dict) else {}
        if row.get("origin") in (None, "import", "runtrace"):
            result.append(row)
    return result


def _decoded(value: Any) -> Any:
    """Decode a JSON string, or return the value unchanged."""
    if isinstance(value, str):
        try:
            return json.loads(value)
        except (ValueError, TypeError):
            return value
    return value


def _snake(name: str) -> str:
    """A field name in snake_case, whatever style it was written in."""
    parted = re.sub(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", "_", name)
    return re.sub(r"[^a-z0-9]+", "_", parted.lower()).strip("_")


def _field_paths(value: Any, prefix: str = "", depth: int = 0) -> set[str]:
    """Dotted path of every key in a JSON body, empty values included, list items flattened."""
    if depth > _MAX_DEPTH:
        return set()
    if isinstance(value, list):
        return {path for child in value for path in _field_paths(child, prefix, depth + 1)}
    if not isinstance(value, dict):
        return set()
    paths = set()
    for key, child in value.items():
        path = f"{prefix}.{key}" if prefix else str(key)
        paths |= {path} | _field_paths(child, path, depth + 1)
    return paths


def _actor_dependent_fields(events: Sequence[dict[str, Any]]) -> set[str]:
    """Dotted path of fields that one operation returned to some actors and left out for others.
    An actor counts only if it is known, the call succeeded, and it saw the object the field belongs to.
    """
    seen: dict[str, dict[str, set[str]]] = {}   # operation id -> actor -> field paths it got back
    for event in events:
        operation, actor = event.get("operation_id"), event.get("actor")
        paths = _field_paths(_decoded(event.get("response_redacted")))
        if operation and actor not in (None, "unknown") and paths and 200 <= int(event.get("status") or 0) < 300:
            seen.setdefault(operation, {}).setdefault(actor, set()).update(paths)
    names = set()
    for by_actor in seen.values():
        for path in set().union(*by_actor.values()):
            parent, dot, _ = path.rpartition(".")
            if any(path not in paths and any(p.startswith(parent + dot) for p in paths) for paths in by_actor.values()):
                names.add(path)
    return names


def _classify_resource(
    resource: str, ops: Sequence[Any], event_rows: Sequence[dict[str, Any]],
) -> tuple[list[FieldClassification], list[dict[str, str]]]:
    """Field records and mass-assignment candidates of one resource type, from its own operations and events."""
    declared: dict[str, dict[str, Any]] = {}
    response_names: set[str] = set()
    writable_names: set[str] = set()
    request_map: dict[str, set[str]] = {}
    response_map: dict[str, set[str]] = {}
    for op in ops:
        for schema in _request_schemas(op):
            for name, node in _schema_fields(schema):
                writable_names.add(name)
                request_map.setdefault(name, set()).add(op.operation_id)
                declared.setdefault(name, {}).setdefault("request", []).append(node)
        for schema in _response_schemas(op):
            for name, node in _schema_fields(schema):
                response_names.add(name)
                response_map.setdefault(name, set()).add(op.operation_id)
                declared.setdefault(name, {}).setdefault("response", []).append(node)
    actor_dependent = _actor_dependent_fields(event_rows)
    observed = {path for event in event_rows for path in _field_paths(_decoded(event.get("response_redacted")))}
    all_names = set(declared) | observed
    records: list[FieldClassification] = []
    mass_assignment: list[dict[str, str]] = []
    for field_name in sorted(all_names):
        nodes = declared.get(field_name, {})
        req_nodes = nodes.get("request", [])
        resp_nodes = nodes.get("response", [])
        signals: dict[str, set[str]] = {k: set() for k in ("user_writable", "server_controlled", "ownership_bearing", "sensitive_candidate")}
        if resp_nodes and not req_nodes:
            signals["server_controlled"].add("response_only")
        if any(node.get("readOnly") is True for node in (*req_nodes, *resp_nodes)):
            signals["server_controlled"].add("readOnly")
        if any(node.get("writeOnly") is True for node in (*req_nodes, *resp_nodes)):
            signals["user_writable"].add("writeOnly")
        if req_nodes and not resp_nodes:
            signals["user_writable"].add("write_only_asymmetry")
        if req_nodes:
            signals["user_writable"].add("accepted_by_request_schema")
        candidate = _snake(field_name.rsplit(".", 1)[-1])
        if any(candidate == pattern or ("*" in pattern and re.fullmatch(pattern.replace("*", ".*"), candidate)) for pattern in FROZEN_PATTERNS["ownership"]):
            signals["ownership_bearing"].add("name_pattern")
        if any(candidate == pattern or ("*" in pattern and re.fullmatch(pattern.replace("*", ".*"), candidate)) for pattern in FROZEN_PATTERNS["sensitive"]):
            signals["sensitive_candidate"].add("name_pattern")
        if field_name in observed and field_name not in declared:
            signals["server_controlled"].add("har_undeclared")
        if field_name in actor_dependent:
            signals["sensitive_candidate"].add("per_actor_presence_difference")
        for op in ops:
            for schema in _request_schemas(op):
                if schema.get("additionalProperties") is True and (field_name not in declared or op.operation_id in request_map.get(field_name, set())):
                    signals["user_writable"].add("open_additional_properties")
        for category, fired in signals.items():
            if not fired:
                continue
            ordered = tuple(sorted(fired))
            records.append(FieldClassification(resource, field_name, category, ordered, min(1.0, len(ordered) / 3.0)))
        controlled = bool(signals["server_controlled"] or signals["ownership_bearing"])
        if controlled:
            for op in ops:
                accepted = op.operation_id in request_map.get(field_name, set()) or any(
                    schema.get("additionalProperties") is True for schema in _request_schemas(op)
                )
                if _is_write(op) and accepted:
                    mass_assignment.append({"operation_id": op.operation_id, "field_name": field_name})
    return records, mass_assignment


def classify_fields(
    spec: NormalizedSpec, events: Sequence[Any] = (), types: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Classify the fields of each resource type; confidence = min(1, independent signals / 3).

    ``types`` maps operation ids to resource types; operations without one are grouped as ``unmapped``.
    """
    groups: dict[str, tuple[list[Any], list[dict[str, Any]]]] = {}   # resource type -> its operations and events
    for op in spec.operations:
        groups.setdefault((types or {}).get(op.operation_id, "unmapped"), ([], []))[0].append(op)
    for event in _events(events):
        groups.setdefault((types or {}).get(event.get("operation_id"), "unmapped"), ([], []))[1].append(event)
    records: list[FieldClassification] = []
    mass_assignment: list[dict[str, str]] = []
    for resource, (ops, event_rows) in groups.items():
        found, candidates = _classify_resource(resource, ops, event_rows)
        records.extend(found)
        mass_assignment.extend(candidates)
    records.sort(key=lambda r: (r.resource, r.field_name, r.classification, r.signals))
    mass_assignment.sort(key=lambda x: (x["operation_id"], x["field_name"]))
    return {"fields": [record.__dict__ for record in records], "mass_assignment_candidates": mass_assignment}


def to_artifact(result: dict[str, Any]) -> dict[str, Any]:
    """The ``fields.json`` artifact; ``classify_fields`` already returns it."""
    return result
