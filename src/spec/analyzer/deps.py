"""Stage c: deterministic spec and HAR dependency hints.

The sole special name heuristic is deliberately narrow: a response ``id`` from
an operation whose id contains ``create_<noun>`` feeds a ``<noun>_id`` route
parameter on a route containing that same noun. A bare ``id`` is matched by
name only between operations on the same collection; elsewhere it says nothing.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Literal, Sequence
from urllib.parse import parse_qsl

from src.spec.analyzer.routes import classify_kind
from src.spec.loader import NormalizedSpec

_MAX_DEPTH = 32   # deepest schema or body nesting walked
_BARE_IDS = frozenset({"id", "Id", "ID", "uuid", "guid"})   # id names that do not say of what
_TIER_RANK = {"confirmed": 0, "har": 1, "spec": 2, "refuted": 3}   # edge tier -> sort rank, strongest first


@dataclass(frozen=True)
class DependencyEdge:
    """Directed producer.op.field -> consumer.op.param dependency edge."""

    producer_op: str
    producer_field: str                      # response field that yields the value
    consumer_op: str
    consumer_param: str                      # parameter or body field that takes it
    tier: Literal["spec", "har", "confirmed", "refuted"]   # strength of the evidence for the edge
    basis: str = ""                          # name_type | openapi_link | har_observed
    observation_count: int = 0               # same-actor HAR pairs where the value flowed
    reason: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


def _mapping(value: Any) -> dict[str, Any]:
    """A dict, or a JSON string decoding to one; anything else gives {}."""
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except (ValueError, TypeError):
            return {}
    return value if isinstance(value, dict) else {}


def _schema_fields(schema: Any, prefix: str = "", depth: int = 0) -> list[tuple[str, dict[str, Any]]]:
    """(dotted path, property schema) of every property of a schema, array items flattened."""
    if depth >= _MAX_DEPTH or not isinstance(schema, dict):
        return []
    out: list[tuple[str, dict[str, Any]]] = []
    if schema.get("type") == "array" or "items" in schema:
        out.extend(_schema_fields(schema.get("items"), prefix, depth + 1))
    props = schema.get("properties", {})
    if isinstance(props, dict):
        for name in sorted(props):
            child = props[name]
            path = f"{prefix}.{name}" if prefix else str(name)
            if isinstance(child, dict):
                out.append((path, child))
                out.extend(_schema_fields(child, path, depth + 1))
    return out


def _compatible(left: dict[str, Any], right: dict[str, Any]) -> bool:
    """Can a value of one schema type feed the other? An untyped side always can."""
    a, b = left.get("type"), right.get("type")
    if a is None or b is None or a == b:
        return True
    return {a, b} <= {"integer", "number"}


def _response_fields(operation: Any) -> list[tuple[str, dict[str, Any]]]:
    """Fields of every response schema of an operation."""
    values = []
    for status in sorted(operation.response_schemas):
        media = operation.response_schemas[status]
        for content_type in sorted(media):
            values.extend(_schema_fields(media[content_type]))
    return values


def request_fields(operation: Any) -> list[tuple[str, dict[str, Any]]]:
    """Fields of every request body schema of an operation."""
    values = []
    body = operation.request_body or {}
    for media_type in sorted(body.get("content", {})):
        media = body["content"][media_type]
        if isinstance(media, dict):
            values.extend(_schema_fields(media.get("schema")))
    return values


def _scalar_values(value: Any, prefix: str = "", depth: int = 0) -> list[tuple[str, Any]]:
    """(dotted path, leaf value) of every scalar in a JSON body, list items flattened."""
    if depth > _MAX_DEPTH:
        return []
    out: list[tuple[str, Any]] = []
    if isinstance(value, dict):
        for key in sorted(value):
            path = f"{prefix}.{key}" if prefix else str(key)
            out.extend(_scalar_values(value[key], path, depth + 1))
    elif isinstance(value, list):
        for item in value:
            out.extend(_scalar_values(item, prefix, depth + 1))
    elif prefix:
        out.append((prefix, value))
    return out


def _usable(value: Any) -> bool:
    """Is a value distinctive enough to link two requests? Small numbers, short and redacted strings are not."""
    if isinstance(value, bool) or value is None:
        return False
    if isinstance(value, (int, float)):
        return value < 0 or value > 9
    if isinstance(value, str):
        text = value.strip()
        return len(text) >= 3 and not re.fullmatch(r"(?i)(?:\*+|<redacted>|\[redacted\]|redacted|<.*redacted.*>)", text)
    return False


def _decoded(value: Any) -> Any:
    """Decode a JSON string, or return the value unchanged."""
    if isinstance(value, str):
        try:
            return json.loads(value)
        except (ValueError, TypeError):
            return value
    return value


def _event_order(event: dict[str, Any], index: int) -> tuple[Any, ...]:
    """Sort key putting events in capture order."""
    return (event.get("ts") or "", event.get("ordinal", event.get("sequence", index)), index)


def _event_param_values(event: dict[str, Any], operation: Any | None = None) -> list[tuple[str, Any]]:
    """(parameter, value) pairs a request sent: body fields, query pairs and path parameters."""
    vals = _scalar_values(_mapping(event.get("request_redacted")).get("body"))
    vals.extend(parse_qsl(str(event.get("query") or "")))
    path = str(event.get("path") or "").split("?", 1)[0]
    concrete = path.strip("/").split("/") if path.strip("/") else []
    template = getattr(operation, "route_template", "")
    templated = template.strip("/").split("/") if template.strip("/") else []
    if len(concrete) == len(templated):
        for expected, actual in zip(templated, concrete):
            match = re.fullmatch(r"\{([^{}]+)\}", expected)
            if match:
                vals.append((match.group(1), actual))
    else:
        vals.extend(("path", segment) for segment in concrete)
    return vals


def _spec_edges(spec: NormalizedSpec) -> dict[tuple[str, str, str, str], str]:
    """Edges the spec alone implies (matching name and type, or an OpenAPI link) -> their basis."""
    result: dict[tuple[str, str, str, str], str] = {}
    by_id = {op.operation_id: op for op in spec.operations}
    for producer in spec.operations:
        responses = _response_fields(producer)
        collection = classify_kind(producer.method, producer.route_template)[1]
        for consumer in spec.operations:
            if producer.operation_id == consumer.operation_id:
                continue
            targets: list[tuple[str, dict[str, Any]]] = []
            for param in consumer.parameters:
                if param.get("in") in {"path", "query"}:
                    targets.append((str(param.get("name")), param.get("schema", {})))
            targets.extend(request_fields(consumer))
            same_collection = classify_kind(consumer.method, consumer.route_template)[1] == collection
            for field_path, schema in responses:
                leaf = field_path.rsplit(".", 1)[-1]
                for target_name, target_schema in targets:
                    if (leaf == target_name and (same_collection or leaf not in _BARE_IDS)) or (target_name.endswith("_id") and leaf == "id" and _resource_heuristic(producer, consumer, target_name)):
                        if _compatible(schema, target_schema):
                            edge = (producer.operation_id, field_path, consumer.operation_id, target_name)
                            result.setdefault(edge, "name_type")
    for producer in spec.operations:
        for status, response in sorted(producer.responses.items()):
            links = response.get("links", {}) if isinstance(response, dict) else {}
            if not isinstance(links, dict):
                continue
            for link_name, link in sorted(links.items()):
                if not isinstance(link, dict):
                    continue
                target = by_id.get(link.get("operationId"))
                if target is None:
                    continue
                params = link.get("parameters", {})
                if not isinstance(params, dict):
                    continue
                for target_param, expression in sorted(params.items()):
                    match = re.search(r"\$response\.body#/(.+)$", str(expression))
                    if match:
                        source_field = match.group(1).replace("~1", "/").replace("~0", "~").split("/")[-1]
                        edge = (producer.operation_id, source_field, target.operation_id, str(target_param))
                        result[edge] = "openapi_link"
    return result


def _resource_heuristic(producer: Any, consumer: Any, target_name: str) -> bool:
    """``create_<noun>`` feeds ``<noun>_id`` on a route containing ``/<noun>``."""
    noun_match = re.search(r"create_([a-z0-9]+)", producer.operation_id.lower())
    if not noun_match:
        return False
    noun = noun_match.group(1).rstrip("s")
    route = consumer.route_template.lower()
    return target_name.lower() == f"{noun}_id" and f"/{noun}" in route


def _same_value(left: Any, right: Any) -> bool:
    """Are two values the same, given that URL also carries IDs as texts?"""
    return str(left) == str(right)


def build_dependency_graph(spec: NormalizedSpec, events: Sequence[Any] = ()) -> list[DependencyEdge]:
    """Build dependency hints from declared links/schema shapes and same-actor HAR."""
    edges = _spec_edges(spec)
    counts: dict[tuple[str, str, str, str], int] = {}
    eligible = []
    for index, raw in enumerate(events):
        event = dict(raw) if isinstance(raw, dict) else {}
        if event.get("origin") not in (None, "import", "runtrace"):
            continue
        eligible.append((index, event))
    eligible.sort(key=lambda pair: _event_order(pair[1], pair[0]))
    for i, (_, earlier) in enumerate(eligible):
        actor = earlier.get("actor")
        producer_id = earlier.get("operation_id")
        response = _decoded(earlier.get("response_redacted"))
        for source_name, value in _scalar_values(response):
            if not _usable(value):
                continue
            for _, later in eligible[i + 1:]:
                if later.get("actor") != actor or later.get("operation_id") == producer_id:
                    continue
                consumer_id = later.get("operation_id")
                if not producer_id or not consumer_id:
                    continue
                consumer_op = next((op for op in spec.operations if op.operation_id == consumer_id), None)
                for param, candidate in _event_param_values(later, consumer_op):
                    if _same_value(candidate, value):
                        key = (str(producer_id), source_name, str(consumer_id), param)
                        counts[key] = counts.get(key, 0) + 1
    output = []
    for key in set(edges) | set(counts):
        basis = edges.get(key, "har_observed")
        count = counts.get(key, 0)
        tier = "har" if count else "spec"
        metadata = {"spec_basis": basis} if count and key in edges else {}
        if basis == "har_observed" and count:
            basis = "har_observed"
        output.append(DependencyEdge(*key, tier=tier, basis=basis, observation_count=count, metadata=metadata))
    output.sort(key=lambda e: (_TIER_RANK[e.tier], -e.observation_count, e.basis, e.producer_op, e.producer_field, e.consumer_op, e.consumer_param))
    return output


def to_artifact(edges: Sequence[DependencyEdge]) -> dict[str, Any]:
    """Return the plain mapping written as deps.json."""
    return {"edges": [edge.__dict__ for edge in edges]}
