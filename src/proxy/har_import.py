"""Legacy HAR JSON importer, superseded by ``src.ingest``.

Imported ``_fieldAccess`` extensions are never stored: only the system's own
crawler trace may supply field-access evidence.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import logging
import math
import uuid
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import parse_qsl, urlencode, urlsplit

from src.common.hashing import canonical_fingerprint, sha256_hex
from src.common.logging import log_context
from src.common.redaction import redact_payload
from src.store.store import Store


logger = logging.getLogger(__name__)

# Input limits; a HAR over any of them is refused.
DEFAULT_MAX_FILE_BYTES = 50_000_000      # whole file
DEFAULT_MAX_ENTRIES = 100_000            # entries per file
DEFAULT_MAX_BODY_BYTES = 2_000_000       # one decoded body
MAX_URL_CHARS = 16_384                   # one URL or query string
MAX_HEADER_BYTES = 131_072               # all headers of one entry section


class HarImportError(ValueError):
    """The HAR input is invalid or exceeds the import limits."""


def _pairs(value: Any) -> list[tuple[str, str]]:
    """(name, value) tuples of a HAR name/value array."""
    if value is None:
        return []
    if not isinstance(value, list):
        raise HarImportError("HAR name/value fields must be arrays")
    result = []
    for item in value:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str):
            raise HarImportError("HAR name/value entries must contain a string name")
        result.append((item["name"], str(item.get("value", ""))))
    return result


def _headers(value: Any) -> list[dict[str, str]]:
    """Validated HAR header list within the size limit."""
    if value is None:
        return []
    if not isinstance(value, list):
        raise HarImportError("HAR headers must be an array")
    result = []
    total_size = 0
    for item in value:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str):
            raise HarImportError("HAR header entries must contain a string name")
        header = {"name": item["name"], "value": str(item.get("value", ""))}
        total_size += len(header["name"].encode("utf-8")) + len(header["value"].encode("utf-8"))
        if total_size > MAX_HEADER_BYTES:
            raise HarImportError("HAR headers exceed the per-entry size limit")
        result.append(header)
    return result


def _reject_lab_headers(headers: list[dict[str, str]], *, index: int, section: str) -> None:
    """Refuse an entry that carries an ``x-lab-*`` header."""
    if any(header["name"].lower().startswith("x-lab-") for header in headers):
        raise HarImportError(f"HAR entry {index} contains a reserved x-lab- {section} header")


def _cookies(value: Any) -> list[dict[str, Any]]:
    """Validated HAR cookie list, known attributes kept."""
    if value is None:
        return []
    if not isinstance(value, list):
        raise HarImportError("HAR cookies must be an array")
    output = []
    for item in value:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str):
            raise HarImportError("HAR cookie entries must contain a string name")
        cookie = {"name": item["name"], "value": str(item.get("value", ""))}
        for key in ("path", "domain", "expires", "httpOnly", "secure", "sameSite"):
            if item.get(key) is not None:
                cookie[key] = item[key]
        output.append(cookie)
    return output


def _header_map(headers: list[dict[str, str]]) -> dict[str, str]:
    """Header dict, repeated names joined with ", "; names keep their case."""
    result: dict[str, str] = {}
    for header in headers:
        name = header["name"]
        if name in result:
            result[name] += ", " + header["value"]
        else:
            result[name] = header["value"]
    return result


def _content_bytes(content: Any, *, params: Any = None, max_body_bytes: int) -> tuple[bytes, Any]:
    """(raw bytes, stored value) of a HAR body: parsed JSON, text, or base64 for binary."""
    if content is None:
        if params:
            raw = urlencode(_pairs(params)).encode("utf-8")
            value: Any = raw.decode("utf-8")
        else:
            return b"", None
    else:
        if not isinstance(content, dict):
            raise HarImportError("HAR body content must be an object")
        text = content.get("text", "")
        if not isinstance(text, (str, int, float)):
            raise HarImportError("HAR body text must be a string or scalar")
        text = str(text)
        if not text and params:
            raw = urlencode(_pairs(params)).encode("utf-8")
            value = raw.decode("utf-8")
        elif str(content.get("encoding", "")).lower() == "base64":
            try:
                raw = base64.b64decode(text, validate=True)
            except (ValueError, binascii.Error) as exc:
                raise HarImportError("HAR body has invalid base64 encoding") from exc
        else:
            raw = text.encode("utf-8")
        try:
            value = raw.decode("utf-8")
        except UnicodeDecodeError:
            value = {"encoding": "base64", "data": base64.b64encode(raw).decode("ascii")}
    if len(raw) > max_body_bytes:
        raise HarImportError(f"HAR body exceeds the {max_body_bytes}-byte limit")
    mime_type = str((content or {}).get("mimeType", "")).split(";", 1)[0].strip().lower() if isinstance(content, dict) else ""
    if value is not None and isinstance(value, str) and (mime_type == "application/json" or mime_type.endswith("+json")):
        try:
            value = json.loads(value)
        except json.JSONDecodeError:
            pass
    return raw, value


def _url_fields(request: Mapping[str, Any]) -> tuple[str, str, str, str]:
    """(scheme, host[:port], path, redacted query) of a HAR request."""
    url = request.get("url")
    if not isinstance(url, str):
        raise HarImportError("each HAR request must have a URL")
    if len(url) > MAX_URL_CHARS:
        raise HarImportError("HAR request URL exceeds the size limit")
    parsed = urlsplit(url)
    if parsed.scheme.lower() not in {"http", "https", "ws", "wss"} or not parsed.hostname:
        raise HarImportError(f"HAR request URL must be absolute: {url!r}")
    try:
        port = parsed.port
    except ValueError as exc:
        raise HarImportError(f"HAR request URL has an invalid port: {url!r}") from exc
    hostname = parsed.hostname
    host = f"[{hostname}]" if ":" in hostname else hostname
    if port is not None:
        host = f"{host}:{port}"
    query = parsed.query
    if not query and request.get("queryString"):
        query = urlencode(_pairs(request["queryString"]), doseq=True)
    if len(query) > MAX_URL_CHARS:
        raise HarImportError("HAR query string exceeds the size limit")
    query = _redact_query(query)
    return parsed.scheme.lower(), host, parsed.path or "/", query


def _redact_query(query: str) -> str:
    """Query string with the values of credential-like keys masked."""
    sensitive = ("authorization", "password", "passwd", "secret", "token", "access_token", "refresh_token", "api_key", "client_secret")
    pairs = parse_qsl(query, keep_blank_values=True)
    return urlencode([
        (key, "[REDACTED]" if any(secret in key.lower().replace("-", "_") for secret in sensitive) else value)
        for key, value in pairs
    ], doseq=True)


def _entry_event(
    entry: Mapping[str, Any],
    *,
    index: int,
    source_hash: str,
    source_file: str,
    run_id: str,
    fallback_actor: str,
    max_body_bytes: int,
    operations: list[Mapping[str, Any]] | None,
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """(event row, response row or None) for one HAR entry."""
    request = entry.get("request")
    if not isinstance(request, dict):
        raise HarImportError(f"HAR entry {index} has no request object")
    response = entry.get("response")
    if response is not None and not isinstance(response, dict):
        raise HarImportError(f"HAR entry {index} response must be an object")

    scheme, host, path, query = _url_fields(request)
    method = request.get("method")
    if not isinstance(method, str) or not method.strip():
        raise HarImportError(f"HAR entry {index} has no request method")
    request_headers = _headers(request.get("headers"))
    _reject_lab_headers(request_headers, index=index, section="request")
    request_cookies = _cookies(request.get("cookies"))
    request_content = request.get("postData")
    if request_content is not None and not isinstance(request_content, dict):
        raise HarImportError(f"HAR entry {index} postData must be an object")
    request_content_object = request_content if isinstance(request_content, dict) else None
    request_params = request_content_object.get("params") if request_content_object else None
    request_bytes, request_body = _content_bytes(
        request_content_object,
        params=request_params,
        max_body_bytes=max_body_bytes,
    )
    request_header_map = _header_map(request_headers)
    redacted_request_headers = redact_payload(request_headers)
    actor_value = entry.get("_actor") or request.get("_actor") or fallback_actor
    actor = str(actor_value) if actor_value else "unknown"
    if len(actor) > 256:
        raise HarImportError(f"HAR entry {index} actor label exceeds the size limit")
    entry_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"har:{run_id}:{actor}:{source_hash}:{index}"))
    metadata = {
        "scheme": scheme,
        "content_length": len(request_bytes),
        "content_type": (
            request_header_map.get("Content-Type")
            or request_header_map.get("content-type")
            or (request_content_object or {}).get("mimeType")
        ),
        "import_index": index,
    }
    request_fingerprint = canonical_fingerprint({
        "method": method.upper(),
        "host": host,
        "path": path,
        "query": query,
        "headers": redacted_request_headers,
        "body_sha256": sha256_hex(request_bytes),
    })
    operation_id = None
    undocumented = None
    if operations is not None:
        operation_id = _match_operation(method, path, operations)
        undocumented = operation_id is None
    event = {
        "event_id": entry_id,
        "run_id": run_id,
        "sequence_id": None,
        "step_idx": None,
        "ts": _optional_text(entry.get("startedDateTime")),
        "origin": "import",
        "actor": actor,
        "operation_id": operation_id,
        "method": method.upper(),
        "host": host,
        "path": path,
        "query": query,
        "gateway_verdict": "imported",
        "gateway_reason": None,
        "rule_id": None,
        "status": None,
        "valid_request": None,
        "request_redacted": {"headers": redacted_request_headers, "cookies": request_cookies, "body": request_body},
        "response_redacted": None,
        "raw_body_hash": sha256_hex(request_bytes),
        "request_fingerprint": request_fingerprint,
        "response_hash": None,
        "normalized_hash": None,
        "normalization_version": None,
        "before_state_hash": None,
        "after_state_hash": None,
        "undocumented": bool(undocumented),
        "source_file": source_file,
        "metadata": metadata,
    }
    if response is None:
        return event, None

    response_headers = _headers(response.get("headers"))
    _reject_lab_headers(response_headers, index=index, section="response")
    response_cookies = _cookies(response.get("cookies"))
    response_content = response.get("content")
    response_bytes, response_body = _content_bytes(response_content, max_body_bytes=max_body_bytes)
    response_header_map = _header_map(response_headers)
    elapsed = _optional_float(entry.get("time"))
    response_record = {
        "event_id": entry_id,
        "ts": _optional_text(entry.get("startedDateTime")),
        "status": _optional_int(response.get("status")),
        "elapsed_ms": elapsed,
        "response_redacted": response_body,
        "response_hash": sha256_hex(response_bytes),
        "normalized_hash": None,
        "normalization_version": None,
        "before_state_hash": None,
        "after_state_hash": None,
        "metadata": {
            "headers": response_headers,
            "cookies": response_cookies,
            "body_bytes": len(response_bytes),
            "content_type": response_header_map.get("Content-Type") or response_header_map.get("content-type"),
            "timings": entry.get("timings") if isinstance(entry.get("timings"), dict) else {},
        },
    }
    return event, response_record


def _optional_text(value: Any) -> str | None:
    """A non-empty string, else None."""
    return value if isinstance(value, str) and value else None


def _match_operation(method: str, path: str, operations: list[Mapping[str, Any]]) -> str | None:
    """Operation id matching method and path; the most literal segments win."""
    path_segments = path.strip("/").split("/") if path.strip("/") else []
    matches: list[tuple[int, str]] = []
    for operation in operations:
        if not isinstance(operation, Mapping):
            continue
        op_method = operation.get("method")
        template = operation.get("route_template")
        op_id = operation.get("operation_id")
        if not all(isinstance(value, str) for value in (op_method, template, op_id)):
            continue
        if op_method.upper() != method.upper():
            continue
        template_segments = template.strip("/").split("/") if template.strip("/") else []
        if len(template_segments) != len(path_segments):
            continue
        literal_count = 0
        for expected, actual in zip(template_segments, path_segments):
            if expected.startswith("{") and expected.endswith("}"):
                if not actual:
                    break
            elif expected == actual:
                literal_count += 1
            else:
                break
        else:
            matches.append((literal_count, op_id))
    return max(matches, key=lambda item: item[0])[1] if matches else None


def _optional_int(value: Any) -> int | None:
    """An int, else None."""
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def _optional_float(value: Any) -> float | None:
    """A finite float, else None."""
    try:
        number = float(value) if value is not None else None
        return number if number is not None and math.isfinite(number) else None
    except (TypeError, ValueError):
        return None


def _read_har_json(data: bytes, *, max_entries: int) -> dict[str, Any]:
    """Parse HAR JSON and check its top level and entry count."""
    try:
        document = json.loads(data.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HarImportError(f"invalid JSON HAR: {exc}") from exc
    if not isinstance(document, dict) or not isinstance(document.get("log"), dict):
        raise HarImportError("HAR JSON must contain a top-level log object")
    entries = document["log"].get("entries")
    if not isinstance(entries, list):
        raise HarImportError("HAR log must contain an entries array")
    if len(entries) > max_entries:
        raise HarImportError(f"HAR exceeds the {max_entries}-entry limit")
    return document


def import_har(
    path: str | Path,
    store: Store,
    *,
    run_id: str,
    actor: str | None = None,
    operations: list[Mapping[str, Any]] | None = None,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_entries: int = DEFAULT_MAX_ENTRIES,
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
) -> dict[str, Any]:
    """Import a HAR JSON file into ``Store`` as historical traffic.

    File type is detected from its contents, not its extension; non-JSON
    content is rejected.
    Actor identity comes from the HAR ``_actor`` extension, with ``actor`` as
    the per-file fallback.
    """
    source = Path(path)
    if not run_id:
        raise ValueError("run_id is required when importing HAR")
    if min(max_file_bytes, max_entries, max_body_bytes) <= 0:
        raise ValueError("HAR import limits must be positive")
    try:
        size = source.stat().st_size
        if size > max_file_bytes:
            raise HarImportError(f"HAR exceeds the {max_file_bytes}-byte file limit")
        raw = source.read_bytes()
        if len(raw) > max_file_bytes:
            raise HarImportError(f"HAR exceeds the {max_file_bytes}-byte file limit")
        source_hash = hashlib.sha256(raw).hexdigest()
        marker = raw.lstrip(b"\xef\xbb\xbf\x00\t\r\n ")[:1]
        if marker in {b"{", b"["}:
            document = _read_har_json(raw, max_entries=max_entries)
            source_format = "json"
        else:
            raise HarImportError("unknown HAR format; expected HAR JSON")

        entries = document["log"]["entries"]
        if not isinstance(entries, list):
            raise HarImportError("HAR entries must be an array")
        fallback_actor = actor or "unknown"
        events: list[dict[str, Any]] = []
        responses: list[dict[str, Any]] = []
        for index, entry in enumerate(entries):
            if not isinstance(entry, dict):
                raise HarImportError(f"HAR entry {index} must be an object")
            event, response = _entry_event(
                entry,
                index=index,
                source_hash=source_hash,
                source_file=str(source.resolve()),
                run_id=run_id,
                fallback_actor=fallback_actor,
                max_body_bytes=max_body_bytes,
                operations=operations,
            )
            events.append(event)
            if response is not None:
                responses.append(response)

        event_count = 0
        response_count = 0
        batch_size = 500
        for start in range(0, len(events), batch_size):
            event_count += store.append_events(events[start:start + batch_size])
        for start in range(0, len(responses), batch_size):
            response_count += store.append_responses(responses[start:start + batch_size])
        logger.info(
            "imported HAR source_format=%s entries=%d events_inserted=%d responses_inserted=%d",
            source_format,
            len(entries),
            event_count,
            response_count,
            extra={"run_id": run_id},
        )
        return {
            "source_file": str(source.resolve()),
            "source_format": source_format,
            "run_id": run_id,
            "entries": len(entries),
            "events_inserted": event_count,
            "responses_inserted": response_count,
            "status": "imported",
        }
    except Exception:
        with log_context(run_id=run_id):
            logger.exception("proxy.har_import action_failure: could not import HAR")
        raise


__all__ = ["HarImportError", "import_har"]
