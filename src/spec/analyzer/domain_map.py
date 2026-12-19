"""Incremental, owner-supplied API examples and semantic field correlations.

This map is separate from the automated dependency graph. It stores field
metadata, not payload values, and ranks possible response-to-request bindings.
Sentence Transformers is an optional runtime dependency, loaded only when a
map is updated with ``SentenceTransformerRanker``.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Mapping, Protocol

import yaml

MAP_SCHEMA_VERSION = "api-domain-map/1.0"
DEFAULT_MODEL = "sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2"
_REDACTED = re.compile(r"(?i)(?:\*+|<redacted>|\[redacted\]|redacted)")


class SimilarityRanker(Protocol):
    """Scores semantic similarity of two field descriptions in [0, 1]."""

    def score(self, left: str, right: str) -> float: ...


class SentenceTransformerRanker:
    """Sentence Transformers cosine similarity, loaded on the first comparison."""

    def __init__(self, model_name: str = DEFAULT_MODEL) -> None:
        self.model_name = model_name
        self.model = None
        self._embeddings: dict[str, Any] = {}

    def _load_model(self) -> Any:
        if self.model is None:
            try:
                from sentence_transformers import SentenceTransformer
            except ImportError as exc:  # pragma: no cover - optional dependency
                raise RuntimeError(
                    "Install the semantic extra with `pip install -e '.[semantic]'`"
                ) from exc
            self.model = SentenceTransformer(self.model_name)
        return self.model

    def _embedding(self, text: str) -> Any:
        if text not in self._embeddings:
            self._embeddings[text] = self._load_model().encode(text, normalize_embeddings=True)
        return self._embeddings[text]

    def score(self, left: str, right: str) -> float:
        # Cached normalized embeddings make repeated ranking within a process cheap.
        similarity = float(self._embedding(left) @ self._embedding(right))
        return max(0.0, min(1.0, similarity))


def _operation_id(method: str, path: str) -> str:
    return f"{method.upper()} {path}"


def _field_type(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    if isinstance(value, Mapping):
        return "object"
    return type(value).__name__


def _shape(value: Any) -> str:
    """Privacy-preserving value shape; never persist the supplied scalar."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, (int, float)):
        return "numeric"
    if isinstance(value, str):
        text = value.strip()
        if _REDACTED.fullmatch(text):
            return "redacted"
        if re.fullmatch(r"[0-9a-fA-F-]{32,36}", text):
            return "uuid_like"
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}(?:[T ].*)?", text):
            return "date_like"
        groups = []
        for char in text:
            kind = "D" if char.isdigit() else "L" if char.isalpha() else "X"
            if not groups or groups[-1][0] != kind:
                groups.append([kind, 1])
            else:
                groups[-1][1] += 1
        return "".join(f"{kind}{min(count, 8)}" for kind, count in groups) or "empty_string"
    if isinstance(value, list):
        return "array"
    if isinstance(value, Mapping):
        return "object"
    return _field_type(value)


def _flatten(value: Any, prefix: str = "", depth: int = 0) -> list[tuple[str, Any]]:
    if depth >= 32:
        return []
    if isinstance(value, Mapping):
        out: list[tuple[str, Any]] = []
        for key, child in sorted(value.items(), key=lambda item: str(item[0])):
            path = f"{prefix}.{key}" if prefix else str(key)
            out.extend(_flatten(child, path, depth + 1))
        return out
    if isinstance(value, list):
        out = []
        for child in value:
            out.extend(_flatten(child, prefix + "[]", depth + 1))
        return out
    return [(prefix, value)] if prefix else []


def _extract_fields(api: Mapping[str, Any], op_id: str) -> list[dict[str, Any]]:
    fields: list[dict[str, Any]] = []

    def add(location: str, values: Any) -> None:
        for path, value in _flatten(values):
            leaf = path.rsplit(".", 1)[-1].replace("[]", "")
            fields.append({
                "api": op_id,
                "location": location,
                "path": path,
                "name": leaf,
                "type": _field_type(value),
                "value_shape": _shape(value),
            })

    request = api.get("request") or {}
    response = api.get("response") or {}
    for key in ("path_params", "query", "headers", "body"):
        add(f"request.{key}", request.get(key))
    add("response.headers", response.get("headers"))
    add("response.body", response.get("body"))
    return fields


def _field_text(domain: str, api: Mapping[str, Any], field: Mapping[str, Any]) -> str:
    operation = f"{api.get('method', '')} {api.get('path', '')}"
    summary = api.get("summary") or ""
    description = api.get("description") or ""
    field_description = field.get("description") or ""
    return (
        f"Domain {domain}. API {operation}. {summary} {description}. "
        f"Field {field['path']} named {field['name']}, at {field['location']}, "
        f"type {field['type']}, example shape {field['value_shape']}. {field_description}"
    )


def _compatible_types(source: str, target: str) -> bool:
    if source == target:
        return True
    return {source, target} <= {"integer", "number"}


def _correlation_score(
    source_domain: str,
    source_api: Mapping[str, Any],
    source: Mapping[str, Any],
    target_domain: str,
    target_api: Mapping[str, Any],
    target: Mapping[str, Any],
    ranker: SimilarityRanker,
) -> dict[str, Any]:
    semantic = ranker.score(
        _field_text(source_domain, source_api, source),
        _field_text(target_domain, target_api, target),
    )
    type_ok = _compatible_types(str(source["type"]), str(target["type"]))
    shape_ok = source["value_shape"] == target["value_shape"]
    # Semantics carries the majority of the score; schema/shape are supporting
    # signals and incompatible types impose a penalty.
    score = 0.72 * semantic + 0.18 * float(type_ok) + 0.10 * float(shape_ok)
    if not type_ok:
        score -= 0.35
    score = round(max(0.0, min(1.0, score)), 4)
    evidence = [f"semantic_similarity={semantic:.4f}"]
    evidence.append("compatible_type" if type_ok else "incompatible_type")
    evidence.append("same_example_shape" if shape_ok else "different_example_shape")
    return {
        "source": f"{source_domain}.{source['api']}.{source['location']}.{source['path']}",
        "target": f"{target_domain}.{target['api']}.{target['location']}.{target['path']}",
        "source_domain": source_domain,
        "source_api": source["api"],
        "source_location": source["location"],
        "source_path": source["path"],
        "target_domain": target_domain,
        "target_api": target["api"],
        "target_location": target["location"],
        "target_path": target["path"],
        "relation": "binding_candidate" if str(target["location"]).startswith("request.") else "domain_candidate",
        "score": score,
        "confidence": "candidate",
        "evidence": evidence,
    }


def _all_fields(registry: Mapping[str, Any]) -> list[tuple[str, Mapping[str, Any], Mapping[str, Any]]]:
    result = []
    for domain, entry in sorted((registry.get("domains") or {}).items()):
        for operation in entry.get("operations", []):
            if operation.get("status") != "active":
                continue
            for field in operation.get("fields", []):
                result.append((domain, operation, field))
    return result


def recompute_correlations(
    registry: dict[str, Any],
    ranker: SimilarityRanker,
    *,
    limit_per_source: int = 20,
    minimum_score: float = 0.0,
) -> None:
    """Rank each response field against request inputs and fields in other responses."""
    fields = _all_fields(registry)
    sources = [row for row in fields if str(row[2]["location"]).startswith("response.")]
    targets = fields
    correlations = []
    for source_domain, source_api, source_field in sources:
        ranked = []
        for target_domain, target_api, target_field in targets:
            if (source_api["api_id"], source_field["path"]) == (target_api["api_id"], target_field["path"]):
                continue
            ranked.append(_correlation_score(
                source_domain, source_api, source_field,
                target_domain, target_api, target_field, ranker,
            ))
        ranked.sort(key=lambda item: (-item["score"], item["target"]))
        for rank, item in enumerate((x for x in ranked if x["score"] >= minimum_score), start=1):
            item["rank"] = rank
            correlations.append(item)
            if rank >= limit_per_source:
                break
    correlations.sort(key=lambda item: (item["source"], item["rank"], item["target"]))
    registry["correlations"] = correlations
    registry["ranker"] = {
        "kind": type(ranker).__name__,
        "model": getattr(ranker, "model_name", None),
    }


def load_registry(path: str | Path) -> dict[str, Any]:
    source = Path(path)
    if not source.exists():
        return {"schema_version": MAP_SCHEMA_VERSION, "domains": {}, "correlations": []}
    data = yaml.safe_load(source.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("schema_version") != MAP_SCHEMA_VERSION:
        raise ValueError(f"Unsupported or invalid API domain map: {source}")
    data.setdefault("domains", {})
    data.setdefault("correlations", [])
    return data


def add_api(
    registry: dict[str, Any],
    api: Mapping[str, Any],
    ranker: SimilarityRanker,
    *,
    limit_per_source: int = 20,
    minimum_score: float = 0.0,
) -> dict[str, Any]:
    """Upsert one API example by domain + method/path and recalculate ranks."""
    domain = str(api.get("domain_key") or "").strip()
    method = str(api.get("method") or "").upper().strip()
    path = str(api.get("path") or "").strip()
    if not domain or not method or not path:
        raise ValueError("API input requires domain_key, method, and path")
    if method != "GET":
        operation = {
            "api_id": _operation_id(method, path), "method": method, "path": path,
            "status": "pending_examples", "fields": [],
        }
    else:
        operation = {
            "api_id": _operation_id(method, path), "method": method, "path": path,
            "summary": api.get("summary"), "description": api.get("description"),
            "status": "active", "fields": [],
        }
        operation["fields"] = _extract_fields(api, operation["api_id"])
    domains = registry.setdefault("domains", {})
    entry = domains.setdefault(domain, {"operations": []})
    operations = entry.setdefault("operations", [])
    operations[:] = [item for item in operations if item.get("api_id") != operation["api_id"]]
    operations.append(operation)
    operations.sort(key=lambda item: item["api_id"])
    if operation["status"] == "active":
        recompute_correlations(
            registry, ranker,
            limit_per_source=limit_per_source,
            minimum_score=minimum_score,
        )
    return operation


def summarize_operation(registry: Mapping[str, Any], domain: str, api_id: str) -> dict[str, Any]:
    """Return the compact domain/API/fields/matches view for a newly added API."""
    domain_entry = (registry.get("domains") or {}).get(domain) or {}
    operation = next(
        (item for item in domain_entry.get("operations", []) if item.get("api_id") == api_id),
        None,
    )
    if operation is None:
        raise KeyError(f"Unknown API operation {domain}:{api_id}")

    fields: dict[str, list[dict[str, str]]] = {}
    for field in operation.get("fields", []):
        location = str(field["location"])
        if location == "response.body":
            group = "response"
        elif location == "request.body":
            group = "request"
        else:
            group = location
        fields.setdefault(group, []).append({"path": str(field["path"]), "type": str(field["type"])})

    grouped: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for item in registry.get("correlations", []):
        if item.get("source_domain") != domain or item.get("source_api") != api_id:
            continue
        key = (str(item["source_location"]), str(item["source_path"]), str(item["target_domain"]))
        reason = (
            f"Ranked by semantic, type, and value-shape similarity (score {item['score']:.2f}); "
            "the examples do not establish that these fields carry the same value."
        )
        grouped.setdefault(key, []).append({
            "key": item["target_domain"],
            "target": f"{item['target_domain']}.{_display_target_path(item)}",
            "rank": item["rank"],
            "confidence": item["confidence"],
            "relation": item["relation"],
            "reason": reason,
        })

    correlations = []
    for (location, source_path, target_domain), matches in sorted(grouped.items()):
        correlations.append({
            "key": target_domain,
            "field": source_path,
            "matches": [
                {k: v for k, v in match.items() if k != "key"}
                for match in sorted(matches, key=lambda item: (item["rank"], item["target"]))
            ],
        })
    return {
        "domain": domain,
        "api": api_id,
        "fields": fields,
        "correlations": correlations,
        "status": operation["status"],
    }


def get_domain_correlations(
    domain: str,
    registry_path: str | Path = "docs/api-domain-map.yaml",
) -> dict[str, Any]:
    """Read the persisted map and return ranked correlations involving a domain.

    ``outgoing`` contains fields produced by this domain; ``incoming`` contains
    other-domain fields whose ranked targets point into this domain. Entries
    remain candidates and carry their score, rank, relation, and evidence.
    """
    registry = load_registry(registry_path)
    if domain not in (registry.get("domains") or {}):
        raise KeyError(f"Unknown domain key: {domain}")
    outgoing = [
        item for item in registry.get("correlations", [])
        if item.get("source_domain") == domain
    ]
    incoming = [
        item for item in registry.get("correlations", [])
        if item.get("target_domain") == domain
    ]
    return {
        "domain": domain,
        "outgoing": outgoing,
        "incoming": incoming,
    }


def _display_target_path(correlation: Mapping[str, Any]) -> str:
    path = str(correlation["target_path"])
    location = str(correlation["target_location"])
    prefix = location + "."
    if path.startswith(prefix):
        path = path[len(prefix):]
    return path


def write_registry(path: str | Path, registry: Mapping[str, Any]) -> None:
    """Write stable YAML; field scalar payloads are not present in the map."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(yaml.safe_dump(
        dict(registry), sort_keys=False, allow_unicode=True, width=100,
    ), encoding="utf-8")
