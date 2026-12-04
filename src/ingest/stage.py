"""Shared ingest stage: attribute, match, hash, redact, store.

Adapters hand over raw ``ImportedExchange`` records. This stage is the only
place that decides an actor, so actor identity always comes from the inventory
and never from labels written into the capture.
"""
from __future__ import annotations

import hashlib
import logging
import uuid
from collections import Counter
from typing import Any, Iterable, Mapping
from urllib.parse import parse_qsl, urlencode

from src.common.hashing import canonical_fingerprint, sha256_hex
from src.common.redaction import redact_payload
from src.inventory import ANONYMOUS, UNKNOWN, Inventory, InventoryError
from src.store.store import Store

from .operations import OperationMatcher
from .types import ImportedExchange

logger = logging.getLogger(__name__)

_SENSITIVE_QUERY = (
    "authorization", "password", "passwd", "secret", "token",
    "access_token", "refresh_token", "api_key", "client_secret",
)
_TOKEN_KEYS = {"token", "accesstoken", "jwt", "idtoken"}
_BATCH = 500


def redact_query(query: str) -> str:
    pairs = parse_qsl(query, keep_blank_values=True)
    return urlencode(
        [
            (k, "[REDACTED]" if any(s in k.lower().replace("-", "_") for s in _SENSITIVE_QUERY) else v)
            for k, v in pairs
        ],
        doseq=True,
    )


def _header_map(headers: list[dict[str, str]]) -> dict[str, str]:
    result: dict[str, str] = {}
    for header in headers:
        name = header["name"]
        result[name] = result[name] + ", " + header["value"] if name in result else header["value"]
    return result


def _norm_key(name: str) -> str:
    return "".join(ch for ch in name.lower() if ch.isalnum())


def _attribute(
    inventory: Inventory, exchange: ImportedExchange, fallback: str | None
) -> tuple[str, str]:
    """Return (actor label, how it was decided). Reads raw headers in memory only."""
    headers = _header_map(exchange.request_headers)
    label = inventory.resolve_actor(headers)
    has_cookie = bool(exchange.request_cookies) or any(
        n.lower() == "cookie" for n in headers
    )
    if label == ANONYMOUS and has_cookie:
        label = UNKNOWN  # a credential is present in a form the inventory cannot read
    if label == UNKNOWN:
        if fallback:
            return fallback, "file_fallback"
        return UNKNOWN, "unattributed"
    return label, "anonymous" if label == ANONYMOUS else "inventory"


def _learn_binding(inventory: Inventory, exchange: ImportedExchange) -> bool:
    """If a 2xx JSON response carries a token plus one actor's identifiers, bind them."""
    response = exchange.response
    if response is None or not (response.status and 200 <= response.status < 300):
        return False
    body = response.value
    if not isinstance(body, dict):
        return False
    token = next(
        (v for k, v in body.items() if _norm_key(str(k)) in _TOKEN_KEYS and isinstance(v, str) and v),
        None,
    )
    label = inventory.match_fields(body)
    if not token or not label:
        return False
    try:
        inventory.bind_credential(token, label)
    except InventoryError:
        return False
    return True


def _parameter_names(exchange: ImportedExchange) -> set[str]:
    names = {k for k, _ in parse_qsl(exchange.query, keep_blank_values=True)}
    if isinstance(exchange.request_value, dict):
        names |= {str(k) for k in exchange.request_value}
    return names


def ingest_exchanges(
    exchanges: Iterable[ImportedExchange],
    store: Store,
    *,
    inventory: Inventory,
    run_id: str,
    source_hash: str,
    source_file: str,
    source_format: str,
    operations: Iterable[Any] | None = None,
    fallback_actor: str | None = None,
) -> dict[str, Any]:
    """Process exchanges in capture order and write them to ``store``.

    Nothing is written until every exchange has been processed.
    """
    if not run_id:
        raise ValueError("run_id is required when importing")
    if fallback_actor is not None:
        inventory.actor(fallback_actor)  # KeyError for a label the inventory does not know
    matcher = OperationMatcher(operations) if operations is not None else None

    events: list[dict[str, Any]] = []
    responses: list[dict[str, Any]] = []
    total = bindings = ambiguous = undocumented = 0
    skipped: Counter[str] = Counter()
    actors: Counter[str] = Counter()
    op_counts: Counter[str] = Counter()
    params: dict[str, set[str]] = {}

    for ex in exchanges:
        total += 1
        if not inventory.is_in_scope(ex.scheme, ex.host, ex.path):
            skipped[ex.host] += 1
            continue

        actor, how = _attribute(inventory, ex, fallback_actor)
        if _learn_binding(inventory, ex):
            bindings += 1

        op_id: str | None = None
        is_undocumented = False
        if matcher is not None:
            op_id, amb = matcher.match(ex.method, ex.path)
            ambiguous += amb
            is_undocumented = op_id is None
            undocumented += is_undocumented
        if op_id:
            op_counts[op_id] += 1
            params.setdefault(op_id, set()).update(_parameter_names(ex))
        actors[actor] += 1

        event_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"har:{run_id}:{source_hash}:{ex.index}"))
        header_map = _header_map(ex.request_headers)
        redacted_headers = redact_payload(ex.request_headers)
        raw_hash = sha256_hex(ex.request_body)  # hash before redaction
        query = redact_query(ex.query)
        events.append({
            "event_id": event_id,
            "run_id": run_id,
            "workflow_id": None,
            "sequence_id": None,
            "step_idx": None,
            "ts": ex.started,
            "origin": "import",
            "actor": actor,
            "operation_id": op_id,
            "method": ex.method,
            "host": ex.host,
            "path": ex.path,
            "query": query,
            "gateway_verdict": "imported",
            "gateway_reason": None,
            "rule_id": None,
            "status": None,
            "valid_request": None,
            "request_redacted": {
                "headers": redacted_headers,
                "cookies": ex.request_cookies,
                "body": ex.request_value,
            },
            "response_redacted": None,
            "raw_body_hash": raw_hash,
            "request_fingerprint": canonical_fingerprint({
                "method": ex.method, "host": ex.host, "path": ex.path, "query": query,
                "headers": redacted_headers, "body_sha256": raw_hash,
            }),
            "response_hash": None,
            "normalized_hash": None,
            "normalization_version": None,
            "before_state_hash": None,
            "after_state_hash": None,
            "case_id": None,
            "tag": None,
            "undocumented": is_undocumented,
            "source_file": source_file,
            "metadata": {
                "scheme": ex.scheme,
                "content_length": len(ex.request_body),
                "content_type": header_map.get("Content-Type") or header_map.get("content-type") or ex.request_mime,
                "attribution": how,
                "import_index": ex.index,
            },
        })
        if ex.response is not None:
            res = ex.response
            res_headers = _header_map(res.headers)
            responses.append({
                "event_id": event_id,
                "ts": ex.started,
                "status": res.status,
                "elapsed_ms": ex.elapsed_ms,
                "response_redacted": res.value,
                "response_hash": sha256_hex(res.body),
                "normalized_hash": None,
                "normalization_version": None,
                "before_state_hash": None,
                "after_state_hash": None,
                "metadata": {
                    "headers": res.headers,
                    "cookies": res.cookies,
                    "body_bytes": len(res.body),
                    "content_type": res_headers.get("Content-Type") or res_headers.get("content-type"),
                    "timings": ex.timings,
                },
            })

    inserted = response_inserted = 0
    for start in range(0, len(events), _BATCH):
        inserted += store.append_events(events[start:start + _BATCH])
    for start in range(0, len(responses), _BATCH):
        response_inserted += store.append_responses(responses[start:start + _BATCH])

    logger.info(
        "imported source_format=%s entries=%d events_inserted=%d responses_inserted=%d skipped=%d",
        source_format, total, inserted, response_inserted, sum(skipped.values()),
        extra={"run_id": run_id},
    )
    return {
        "status": "imported",
        "source_file": source_file,
        "source_format": source_format,
        "run_id": run_id,
        "entries": total,
        "events_inserted": inserted,
        "responses_inserted": response_inserted,
        "report": {
            "skipped_out_of_scope": dict(sorted(skipped.items())),
            "actors": dict(sorted(actors.items())),
            "unattributed": actors.get(UNKNOWN, 0),
            "operations": dict(sorted(op_counts.items())),
            "undocumented": undocumented,
            "ambiguous": ambiguous,
            "parameters": {op: sorted(names) for op, names in sorted(params.items())},
            "credential_bindings_learned": bindings,
        },
    }
