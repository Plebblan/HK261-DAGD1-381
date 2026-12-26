"""Which resource type an id in a query, header or body points to.

An id in the path belongs to the type of its path and is not handled here.
Sources, strongest first: the inventory's ``id_params``, an OpenAPI link, the
name (``product_id`` names ``products``), and a value seen in the HAR. A bare
``id`` says nothing about a type and is left out. Links are planning hints.
"""

from __future__ import annotations

import re
from typing import Any, Iterable, Mapping

from src.spec.analyzer.deps import request_fields
from src.spec.analyzer.routes import TENANT_PARAM, is_param, segments
from src.spec.loader import NormalizedOperation

_ID_WORDS = frozenset({"id", "uuid", "guid"})  # last word of an id-named input


def words(name: str) -> list[str]:
    """Lower-case singular words of a snake_case, kebab-case or camelCase name."""
    found = [word.lower() for word in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+", name)]
    return [word[:-3] + "y" if word.endswith("ies") else word[:-1] if word.endswith("s") and not word.endswith("ss") else word for word in found]


def is_bare_id(name: str) -> bool:
    """True for ``id``, ``ID``, ``uuid``: an id name that does not say of what."""
    found = words(name)
    return len(found) == 1 and found[0] in _ID_WORDS


def _type_words(name: str, entry: Mapping[str, Any]) -> list[list[str]]:
    """Word lists a type is known by: its name and its collection path."""
    path = [word for part in segments(str(entry.get("collection_path") or "")) if not is_param(part) for word in words(part)]
    return [words(name), path]


def _named_types(stem: list[str], types: Mapping[str, Mapping[str, Any]]) -> list[str]:
    """Types whose name or path ends with ``stem``."""
    return sorted(name for name, entry in types.items() if stem and any(known[-len(stem):] == stem for known in _type_words(name, entry)))


def _declared_types(params: Mapping[str, Iterable[str]], types: Mapping[str, Mapping[str, Any]]) -> dict[str, set[str]]:
    """Input name -> types whose inventory entry lists it in ``id_params``."""
    out: dict[str, set[str]] = {}
    for declared, names in params.items():
        matches = [declared] if declared in types else _named_types(words(declared), types)
        for name in names:
            if len(matches) == 1 and not is_bare_id(name):
                out.setdefault(name, set()).add(matches[0])
    return out


def _producer_type(edge: Mapping[str, Any], records: Mapping[str, Mapping[str, Any]], types: Mapping[str, Mapping[str, Any]]) -> str | None:
    """Type whose own id an edge's producer field is, or None when it is another field."""
    record = records.get(str(edge["producer_op"])) or {}
    name = record.get("type")
    *containers, leaf = str(edge["producer_field"]).split(".")
    if name not in types or not (is_bare_id(leaf) or leaf == record.get("item_param")):
        return None
    known = _type_words(name, types[name])
    own = all(container in {"data", "items", "results", "records", "entries"} or any(k[-len(words(container)):] == words(container) for k in known)
              for container in containers)
    return name if own else None


def _inputs(op: NormalizedOperation) -> list[tuple[str, str, str]]:
    """(name, location, dotted path) of every query, header and body input."""
    found = {(str(p["name"]), str(p["in"]), str(p["name"])) for p in op.parameters if p.get("in") in {"query", "header"} and p.get("name")}
    found |= {(path.rsplit(".", 1)[-1], "body", path) for path, _ in request_fields(op)}
    return sorted(found)


def link_ids(operations: Iterable[NormalizedOperation], records: Mapping[str, Mapping[str, Any]], types: Mapping[str, Mapping[str, Any]],
             id_params: Mapping[str, Iterable[str]], edges: Iterable[Mapping[str, Any]]) -> tuple[dict[str, list[dict[str, Any]]], list[dict[str, Any]]]:
    """(operation -> linked ids, ids left without a link).

    Only types whose objects can be read, by id or as a created list, take
    part, so that a path that is really an action does not compete with the
    type it acts on. An input that fits several types is not linked.
    """
    known = {name: entry for name, entry in types.items() if entry["item_reads"] or (entry["creates"] and entry["collection_reads"])}
    declared = _declared_types(id_params, known)
    fed: dict[tuple[str, str, str], set[str]] = {}
    for edge in edges:
        producer = _producer_type(edge, records, known)
        if producer is None or edge.get("tier") == "refuted":
            continue
        link = "openapi_link" in (edge.get("basis"), (edge.get("metadata") or {}).get("spec_basis"))
        for basis, holds in (("openapi_link", link), ("har_observed", bool(edge.get("observation_count")))):
            if holds:
                fed.setdefault((basis, str(edge["consumer_op"]), str(edge["consumer_param"])), set()).add(producer)
    linked: dict[str, list[dict[str, Any]]] = {}
    unlinked: list[dict[str, Any]] = []
    for op in sorted(operations, key=lambda o: o.operation_id):
        for name, where, path in _inputs(op):
            id_named = words(name)[-1:] and words(name)[-1] in _ID_WORDS
            if TENANT_PARAM.match(name) or is_bare_id(name) or not (id_named or name in declared):
                continue
            sources = (
                ("inventory", declared.get(name, set())),
                ("openapi_link", fed.get(("openapi_link", op.operation_id, path), set())),
                ("name", set(_named_types(words(name)[:-1], known)) if id_named else set()),
                ("har_observed", fed.get(("har_observed", op.operation_id, path), set())),
            )
            basis, found = next(((b, f) for b, f in sources if len(f) == 1), (None, set()))
            if basis is not None:
                linked.setdefault(op.operation_id, []).append({"name": name, "in": where, "path": path, "type": next(iter(found)), "basis": basis})
            else:
                candidates = sorted(set().union(*(f for _, f in sources)))
                unlinked.append({"operation_id": op.operation_id, "name": name, "in": where, "path": path,
                                 "reason": "several_types" if candidates else "no_type", "candidates": candidates})
    return linked, unlinked
