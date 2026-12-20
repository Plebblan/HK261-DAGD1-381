"""Use API-domain correlations to bind previously observed request values."""

from __future__ import annotations

import copy
import re
from typing import Any, Mapping, Sequence

from src.spec.analyzer.domain_map import compatible_types
from src.synth.body import RequestDraft

_SENSITIVE_PATH = re.compile(
    r"(?i)(password|passwd|secret|token|api[_-]?key|credential|ssn|card|authorization|cookie|session)"
)
_REDACTED = re.compile(r"(?i)(?:\*+|<redacted>|\[redacted\]|redacted)")


def _api_fields(
    registry: Mapping[str, Any], domain: str, api_id: str, location: str, path: str,
) -> Mapping[str, Any] | None:
    domains = registry.get("domains") or {}
    operations = (domains.get(domain) or {}).get("operations") or []
    operation = next((item for item in operations if item.get("api_id") == api_id), None)
    if operation is None:
        return None
    return next(
        (field for field in operation.get("fields", [])
         if field.get("location") == location and field.get("path") == path),
        None,
    )


def _path_values(value: Any, path: str) -> list[Any]:
    """Read scalar leaves at a dotted path; ``[]`` expands an observed array."""
    parts = path.split(".")

    def visit(node: Any, index: int) -> list[Any]:
        part = parts[index]
        expands = part.endswith("[]")
        key = part[:-2] if expands else part
        if not isinstance(node, Mapping) or key not in node:
            return []
        child = node[key]
        if expands:
            if not isinstance(child, list):
                return []
            children = child
        else:
            children = [child]
        result: list[Any] = []
        for item in children:
            if index == len(parts) - 1:
                if not isinstance(item, (Mapping, list)):
                    result.append(item)
            else:
                result.extend(visit(item, index + 1))
        return result

    return visit(value, 0)


def _usable(value: Any, *paths: str) -> bool:
    if value is None or isinstance(value, (bool, Mapping, list)):
        return False
    if isinstance(value, str) and _REDACTED.fullmatch(value.strip()):
        return False
    return not any(_SENSITIVE_PATH.search(path) for path in paths)


def _value_type(value: Any) -> str | None:
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        return "string"
    return None


def _api_key(operation: Any) -> str:
    return f"{str(operation.method).upper()} {operation.route_template}"


def _event_matches_api(
    event: Mapping[str, Any], api_key: str, api_operation_ids: Mapping[str, str],
) -> bool:
    operation_id = api_operation_ids.get(api_key)
    if operation_id is not None and event.get("operation_id") == operation_id:
        return True
    return f"{str(event.get('method') or '').upper()} {event.get('route_template') or ''}" == api_key


def _observed_binding(
    *,
    source_path: str,
    target_path: str,
    source_api: str,
    target_api: str,
    actor: str,
    events: Sequence[Mapping[str, Any]],
    api_operation_ids: Mapping[str, str],
) -> Any:
    """Return a current response value after imports prove that the field pair is linked."""
    imported_events = [
        (index, event) for index, event in enumerate(events)
        if event.get("origin") == "import" and event.get("actor") == actor
    ]
    confirmed = False
    for target_index, target_event in reversed(imported_events):
        if not _event_matches_api(target_event, target_api, api_operation_ids):
            continue
        target_request = target_event.get("request_redacted") or {}
        target_body = target_request.get("body") if isinstance(target_request, Mapping) else None
        target_values = [
            value for value in _path_values(target_body, target_path)
            if _usable(value, target_path)
        ]
        if not target_values:
            continue
        for source_index, source_event in reversed(imported_events):
            if source_index >= target_index:
                continue
            if not _event_matches_api(source_event, source_api, api_operation_ids):
                continue
            status = source_event.get("status")
            if not isinstance(status, int) or not 200 <= status < 300:
                continue
            response_body = source_event.get("response_redacted")
            source_values = [
                value for value in _path_values(response_body, source_path)
                if _usable(value, source_path)
            ]
            for source_value in source_values:
                matches_target = any(
                    source_value == target_value
                    and (
                        type(source_value) is type(target_value)
                        or (
                            isinstance(source_value, (int, float))
                            and not isinstance(source_value, bool)
                            and isinstance(target_value, (int, float))
                            and not isinstance(target_value, bool)
                        )
                    )
                    for target_value in target_values
                )
                if matches_target:
                    confirmed = True
                    break
            if confirmed:
                break
        if confirmed:
            break
    if not confirmed:
        return None

    for source_event in reversed(events):
        if (source_event.get("actor") != actor
                or source_event.get("origin") not in {"import", "system"}
                or not _event_matches_api(source_event, source_api, api_operation_ids)):
            continue
        status = source_event.get("status")
        if not isinstance(status, int) or not 200 <= status < 300:
            continue
        source_values = [
            value for value in _path_values(source_event.get("response_redacted"), source_path)
            if _usable(value, source_path)
        ]
        if source_values:
            return source_values[0]
    return None


def _set_existing_path(body: dict[str, Any], path: str, value: Any) -> bool:
    parts = path.split(".")
    node: Any = body
    for part in parts[:-1]:
        if not isinstance(node, dict) or part.endswith("[]"):
            return False
        node = node.get(part)
    leaf = parts[-1]
    if not isinstance(node, dict) or leaf.endswith("[]") or leaf not in node:
        return False
    current = node[leaf]
    current_type = _value_type(current)
    value_type = _value_type(value)
    if current_type is None or value_type is None or not compatible_types(current_type, value_type):
        return False
    node[leaf] = copy.deepcopy(value)
    return True


def link_request_body(
    draft: RequestDraft,
    operation: Any,
    *,
    actor: str,
    registry: Mapping[str, Any],
    events: Sequence[Mapping[str, Any]],
    api_operation_ids: Mapping[str, str],
) -> RequestDraft:
    """Apply map candidates only when imported traffic proves the value flow."""
    if not isinstance(draft.body, dict):
        return draft

    correlations = [
        item for item in registry.get("correlations", [])
        if item.get("target_api") == _api_key(operation)
        and item.get("target_location") == "request.body"
        and item.get("relation") == "binding_candidate"
    ]
    correlations.sort(key=lambda item: (item.get("rank", 2**31), str(item.get("source", ""))))
    body = copy.deepcopy(draft.body)
    filled_from = dict(draft.filled_from)
    already_bound: set[str] = set()

    for correlation in correlations:
        target_path = str(correlation.get("target_path") or "")
        source_path = str(correlation.get("source_path") or "")
        if (not target_path or not source_path or target_path in already_bound
                or "[]" in target_path):
            continue
        target_top_level = target_path.split(".", 1)[0]
        if filled_from.get(target_top_level) == "run_tag":
            continue
        source_field = _api_fields(
            registry, str(correlation.get("source_domain")), str(correlation.get("source_api")),
            str(correlation.get("source_location")), source_path,
        )
        target_field = _api_fields(
            registry, str(correlation.get("target_domain")), str(correlation.get("target_api")),
            str(correlation.get("target_location")), target_path,
        )
        if (source_field is None or target_field is None
                or not compatible_types(str(source_field.get("type")), str(target_field.get("type")))):
            continue
        value = _observed_binding(
            source_path=source_path,
            target_path=target_path,
            source_api=str(correlation.get("source_api")),
            target_api=str(correlation.get("target_api")),
            actor=actor,
            events=events,
            api_operation_ids=api_operation_ids,
        )
        source_value_type = _value_type(value)
        if (value is not None and source_value_type is not None
                and compatible_types(source_value_type, str(source_field.get("type")))
                and compatible_types(source_value_type, str(target_field.get("type")))
                and _set_existing_path(body, target_path, value)):
            already_bound.add(target_path)
            filled_from[target_path] = "domain_map"

    if not already_bound:
        return draft
    return RequestDraft(body, filled_from, draft.tag_path)
