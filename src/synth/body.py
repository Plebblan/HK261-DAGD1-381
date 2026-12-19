"""Request bodies, path parameters and nonexistent ids, deterministic from the run id.

Body order: the actor's own HAR request body, else a value per required schema
property (example, default, first enum value, type default). The run tag goes
into one free-text field so tool-created objects can be recognised later.
"""

from __future__ import annotations

import copy
import hashlib
import re
import exrex
from decimal import Decimal, InvalidOperation
import uuid
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

# Property names never chosen to carry the run tag or invented when optional.
_PROTECTED = re.compile(r"(?i)(^id$|_id$|^id_|uuid|owner|tenant|role|admin|status|state|password|secret|token|price|balance|amount|discount|verified|date|time|email|phone|url)")
# Property names that look like free text, preferred for the run tag.
_FREE_TEXT = re.compile(r"(?i)(title|name|subject|description|note|comment|text|body|content|label|summary|message)")
_MAX_DEPTH = 8


@dataclass(frozen=True)
class RequestDraft:
    """A synthesized request body and where each top-level value came from."""

    body: Any                                                # JSON body, or None when the operation takes none
    filled_from: dict[str, str] = field(default_factory=dict)  # property -> har | example | default | enum | type
    tag_path: str | None = None                              # top-level property holding the run tag


def run_tag(run_id: str, actor: str, n: int) -> str:
    """Run-scoped name ``r<run_short>-<actor>-<n>`` written into created objects."""
    return f"r{run_id[:8]}-{actor}-{n}"


def _json_schema(op: Any) -> Mapping[str, Any] | None:
    """The JSON request-body schema of an operation, or None."""
    body = getattr(op, "request_body", None) or {}
    content = body.get("content") or {}
    for media_type in sorted(content):
        if "json" in media_type:
            return (content[media_type] or {}).get("schema") or {}
    return None


def pattern_errors(op: Any, body: Any) -> dict[str, str]:
    """Check declared top-level string patterns without logging request values."""
    if not isinstance(body, Mapping):
        return {}
    properties = (_json_schema(op) or {}).get("properties") or {}
    errors = {}
    for name, node in properties.items():
        value = body.get(name)
        if not isinstance(value, str) or not isinstance(node, Mapping) or "pattern" not in node:
            continue
        try:
            # JSON Schema patterns need only match a substring unless anchored.
            if re.search(node["pattern"], value) is None:
                errors[name] = "pattern_mismatch"
        except (re.error, TypeError, OverflowError):
            errors[name] = "unsupported_pattern"
    return errors

def _pattern_value(schema: Mapping[str, Any]) -> str:
    pattern = schema["pattern"]
    fmt = schema.get("format")

    min_length = schema.get("minLength", 0)
    max_length = schema.get("maxLength", 256)

    def is_valid(candidate: str) -> bool:
        if not min_length <= len(candidate) <= max_length:
            return False
        if not re.search(pattern, candidate):
            return False

        if fmt == "decimal":
            try:
                return Decimal(candidate).is_finite()
            except InvalidOperation:
                return False
        return True
    # Prefer meaningful, deterministic decimal values.
    if fmt == "decimal":
        for candidate in ("123.45", "1.00", "1", "0"):
            if is_valid(candidate):
                return candidate
    # Generic regex generation.
    for i, candidate in enumerate(exrex.generate(pattern, limit=20)):
        if i >= 1000:
            break
        if candidate and is_valid(candidate):
            return candidate
    if is_valid(""):
        return ""
    raise ValueError(
        f"Cannot generate valid value for pattern: {pattern}"
    )

def _value(schema: Mapping[str, Any], name: str, tag: str, depth: int) -> tuple[Any, str]:
    """One value for a schema node and its origin."""
    if "example" in schema:
        return copy.deepcopy(schema["example"]), "example"
    if "default" in schema:
        return copy.deepcopy(schema["default"]), "default"
    if schema.get("enum"):
        return copy.deepcopy(schema["enum"][0]), "enum"
    kind = schema.get("type")
    fmt = schema.get("format")
    if kind in ("string", None) and "pattern" in schema:
        return _pattern_value(schema), "pattern"
    if kind == "integer":
        return max(1, int(schema.get("minimum", 1))), "type"
    if kind == "number":
        return float(schema.get("minimum", 1)), "type"
    if kind == "boolean":
        return False, "type"
    if kind == "array":
        items = schema.get("items") if isinstance(schema.get("items"), Mapping) else {}
        if depth < _MAX_DEPTH and schema.get("minItems"):
            return [_value(items, name, tag, depth + 1)[0]], "type"
        return [], "type"
    if kind == "object" or "properties" in schema:
        return _object(schema, tag, depth + 1)[0], "type"
    if fmt == "email":
        return f"{tag}@example.test", "type"
    if fmt in ("date",):
        return "2026-01-01", "type"
    if fmt in ("date-time",):
        return "2026-01-01T00:00:00Z", "type"
    if fmt in ("uuid", "guid"):
        return str(uuid.UUID(hashlib.sha256(tag.encode()).hexdigest()[:32])), "type"
    return f"{tag}-{name}", "type"


def _object(schema: Mapping[str, Any], tag: str, depth: int) -> tuple[dict[str, Any], dict[str, str]]:
    """Required properties of an object schema, each with a value."""
    props = schema.get("properties") or {}
    required = [name for name in schema.get("required") or [] if name in props]
    result: dict[str, Any] = {}
    origins: dict[str, str] = {}
    for name in sorted(required):
        node = props[name] if isinstance(props[name], Mapping) else {}
        result[name], origins[name] = _value(node, name, tag, depth)
    return result, origins


def _tag_field(schema: Mapping[str, Any] | None, body: Mapping[str, Any]) -> str | None:
    """The top-level string property that carries the run tag: free-text names first, never protected names."""
    props = (schema or {}).get("properties") or {}
    candidates = []
    for name in sorted(set(props) | set(body)):
        node = props.get(name) if isinstance(props.get(name), Mapping) else {}
        declared_string = node.get("type") == "string" and not node.get("enum") and not node.get("format")
        body_string = isinstance(body.get(name), str)
        if (declared_string or (not node and body_string)) and not _PROTECTED.search(name):
            candidates.append(name)
    free = [name for name in candidates if _FREE_TEXT.search(name)]
    return (free or candidates or [None])[0]


def fill_body(op: Any, *, run_tag: str, har_template: Any = None) -> RequestDraft:
    """Body for one request of ``op``: the HAR template if given, else from the schema; the run tag in one free-text field."""
    schema = _json_schema(op)
    if isinstance(har_template, Mapping):
        body: dict[str, Any] = copy.deepcopy(dict(har_template))
        origins = {name: "har" for name in body}
    elif schema is None:
        return RequestDraft(None)
    elif schema.get("type") not in (None, "object") and "properties" not in schema:
        value, origin = _value(schema, "body", run_tag, 0)
        return RequestDraft(value, {"body": origin})
    else:
        body, origins = _object(schema, run_tag, 0)
    tag_path = _tag_field(schema, body)
    if tag_path is not None:
        body[tag_path] = run_tag
        origins[tag_path] = "run_tag"
    return RequestDraft(body, origins, tag_path)


def fill_path(route_template: str, values: Mapping[str, Any]) -> str:
    """Route template with each ``{name}`` replaced by its value; a missing value raises KeyError."""
    return re.sub(r"\{([^}]+)\}", lambda m: str(values[m.group(1)]), route_template)


def nonexistent_id(sample_ids: Sequence[Any], run_id: str, n: int = 1) -> str:
    """An id in the observed format that the run never created.

    Integers: far above the largest observed one. UUIDs: a v4-shaped hash of
    the run id. Anything else: ``r<run>-ghost-<n>``.
    """
    samples = [str(value) for value in sample_ids if value is not None]
    if samples and all(re.fullmatch(r"-?\d+", s) for s in samples):
        return str(max(int(s) for s in samples) + 1_000_000 + n)
    if samples and all(re.fullmatch(r"[0-9a-fA-F-]{32,36}", s) for s in samples):
        digest = hashlib.sha256(f"{run_id}:ghost:{n}".encode()).hexdigest()
        return str(uuid.UUID(digest[:12] + "4" + digest[13:16] + "8" + digest[17:32]))
    return f"r{run_id[:8]}-ghost-{n}"
