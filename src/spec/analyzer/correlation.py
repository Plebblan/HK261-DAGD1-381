"""Rank likely producer-to-consumer data bindings for request generation.

The ranker combines field/header semantics, API operation context, schema types,
and observed value shape. Scores are hints, not proof that two fields share an
identity; callers should prefer confirmed runtime bindings when available.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable


_CAMEL = re.compile(r"([a-z0-9])([A-Z])")
_ID_WORDS = {"id", "uuid", "key", "identifier", "ref", "reference"}
_REDACTED = re.compile(r"(?i)(?:\*+|<redacted>|\[redacted\]|redacted)")
_ALIASES = {
    "loc": "location", "addr": "address", "dept": "departure",
    "depart": "departure", "dest": "destination", "arrive": "arrival",
    "qty": "quantity", "amt": "amount", "num": "number",
    "ts": "timestamp", "dt": "date", "tel": "phone",
    "lat": "latitude", "lon": "longitude", "lng": "longitude",
    "src": "source", "dst": "destination", "orig": "origin",
}
_ROLE_WORDS = {
    "departure": "origin", "depart": "origin", "origin": "origin",
    "pickup": "origin", "from": "origin", "source": "origin",
    "arrival": "destination", "arrive": "destination",
    "destination": "destination", "dropoff": "destination",
    "to": "destination", "target": "destination",
}


@dataclass(frozen=True)
class DataEndpoint:
    """A value-producing or value-consuming location in an API operation."""

    operation: str
    name: str
    location: str = "body"  # body | path | query | header
    value: Any = None
    schema_type: str | None = None
    format: str | None = None


@dataclass(frozen=True)
class Correlation:
    """Ranked possible binding, with a score in [0, 1] and auditable signals."""

    source: DataEndpoint
    target: DataEndpoint
    score: float
    signals: tuple[str, ...]


def _tokens(text: str) -> set[str]:
    text = _CAMEL.sub(r"\1 \2", text)
    return {_ALIASES.get(part.lower(), part.lower()) for part in re.findall(r"[A-Za-z0-9]+", text)}


def _roles(tokens: set[str]) -> set[str]:
    return {_ROLE_WORDS[token] for token in tokens if token in _ROLE_WORDS}


def _shape(value: Any) -> str | None:
    """Return a value-shape signature, e.g. ``aaa999`` -> ``LLLDDD``."""
    if not isinstance(value, str) or len(value) < 3 or _REDACTED.fullmatch(value.strip()):
        return None
    parts = []
    for char in value:
        group = "D" if char.isdigit() else "L" if char.isalpha() else "X"
        if not parts or parts[-1][0] != group:
            parts.append([group, 1])
        else:
            parts[-1][1] += 1
    return "".join(group * min(count, 4) for group, count in parts)


def score_correlation(source: DataEndpoint, target: DataEndpoint) -> Correlation:
    """Score whether a producer value can satisfy a consumer field/parameter.

    Semantic names and operation context carry most of the score. Matching
    string shape alone is deliberately weak and cannot establish a binding.
    """
    signals: list[str] = []
    score = 0.0
    source_tokens, target_tokens = _tokens(source.name), _tokens(target.name)
    source_ops, target_ops = _tokens(source.operation), _tokens(target.operation)
    semantic_source = source_tokens - _ID_WORDS
    semantic_target = target_tokens - _ID_WORDS
    shared = semantic_source & semantic_target
    if shared:
        score += min(0.38, 0.20 + 0.09 * (len(shared) - 1))
        signals.append("shared_name:" + ",".join(sorted(shared)))
    if source_tokens & _ID_WORDS and target_tokens & _ID_WORDS:
        score += 0.16
        signals.append("identifier_semantics")
    source_roles, target_roles = _roles(source_tokens), _roles(target_tokens)
    if source_roles and target_roles:
        if source_roles & target_roles:
            score += 0.12
            signals.append("same_data_role:" + ",".join(sorted(source_roles & target_roles)))
        else:
            score -= 0.30
            signals.append("opposed_data_roles")
    op_shared = (source_ops & target_ops) - {"create", "get", "list", "read", "update", "delete", "post", "put"}
    if op_shared:
        score += min(0.20, 0.10 + 0.05 * (len(op_shared) - 1))
        signals.append("operation_context:" + ",".join(sorted(op_shared)))
    if source.schema_type and target.schema_type:
        compatible = source.schema_type == target.schema_type or {source.schema_type, target.schema_type} <= {"integer", "number"}
        if compatible:
            score += 0.12
            signals.append("compatible_schema_type")
        else:
            score -= 0.45
            signals.append("incompatible_schema_type")
    if source.format and target.format:
        if source.format == target.format:
            score += 0.10
            signals.append("same_format")
        else:
            score -= 0.20
            signals.append("different_format")
    src_shape, dst_shape = _shape(source.value), _shape(target.value)
    if src_shape and dst_shape:
        if src_shape == dst_shape:
            score += 0.12
            signals.append("same_value_shape")
        else:
            score -= 0.08
            signals.append("different_value_shape")
    if source.location == "header" or target.location == "header":
        header_tokens = _tokens(source.name) | _tokens(target.name)
        if header_tokens & {"location", "resource", "object", "report", "ticket", "record", "id", "key"}:
            score += 0.06
            signals.append("header_context")
        else:
            score -= 0.08
            signals.append("header_location_only")
    return Correlation(source, target, round(max(0.0, min(1.0, score)), 4), tuple(signals))


def rank_correlations(
    source: DataEndpoint,
    targets: Iterable[DataEndpoint],
    *,
    minimum_score: float = 0.0,
) -> list[Correlation]:
    """Return consumer candidates by descending score, with stable tie breaks."""
    ranked = [score_correlation(source, target) for target in targets]
    return sorted(
        (item for item in ranked if item.score >= minimum_score),
        key=lambda item: (-item.score, item.target.operation, item.target.location, item.target.name),
    )
