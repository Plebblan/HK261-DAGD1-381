"""Export a run's redacted Store events as a HAR 1.2 interchange artifact."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode


def _pairs(value: Any) -> list[dict[str, str]]:
    """HAR name/value pairs from a dict or a query string."""
    if not value:
        return []
    if isinstance(value, dict):
        return [{"name": str(k), "value": str(v)} for k, v in value.items()]
    if isinstance(value, str):
        return [{"name": k, "value": v} for k, v in parse_qsl(value, keep_blank_values=True)]
    return []


def _is_lab_header(name: str) -> bool:
    """Lab-only headers (``x-lab-*``, ``x-runtrace-*``) never leave the store."""
    lowered = name.strip().lower()
    return lowered.startswith("x-lab-") or lowered.startswith("x-runtrace-")


def _headers(value: Any) -> list[dict[str, str]]:
    """HAR header list from a dict or a list of name/value items, lab headers removed."""
    if isinstance(value, list):
        return [
            {"name": str(item.get("name", "")), "value": str(item.get("value", ""))}
            for item in value
            if isinstance(item, dict) and not _is_lab_header(str(item.get("name", "")))
        ]
    if not isinstance(value, dict):
        return []
    return [
        {"name": str(k), "value": str(v)}
        for k, v in value.items()
        if not _is_lab_header(str(k))
    ]


def _text(value: Any) -> str:
    """Body as HAR text; structured bodies become compact JSON."""
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"), default=str)
    return str(value)


def export_har(store: Any, *, run_id: str, path: str | Path) -> Path:
    """Export redacted request/response records; never reconstruct raw secrets."""
    entries = []
    for event in store.get_events(run_id=run_id):
        if event.get("gateway_verdict") not in {"forwarded", "imported"}:
            continue
        metadata = event.get("metadata") or {}
        request = event.get("request_redacted") or {}
        response = event.get("response_redacted")
        request_headers = request.get("headers", {}) if isinstance(request, dict) else {}
        request_body = request.get("body") if isinstance(request, dict) else request
        response_metadata = event.get("response_metadata") or {}
        response_headers = response_metadata.get("headers", {})
        host = event.get("host") or ""
        path_value = event.get("path") or "/"
        query = event.get("query")
        url = f"http://{host}{path_value}"
        if query:
            url += "?" + str(query)
        request_size = int(metadata.get("content_length") or 0)
        response_size = int(response_metadata.get("body_bytes") or 0)
        elapsed = float(event.get("elapsed_ms") or 0)
        request_record = {
            "method": event.get("method") or "GET",
            "url": url,
            "httpVersion": "HTTP/1.1",
            "headers": _headers(request_headers),
            "queryString": _pairs(query),
            "cookies": request.get("cookies", []) if isinstance(request, dict) else [],
            "headersSize": -1,
            "bodySize": request_size,
        }
        if request_body is not None:
            request_record["postData"] = {
                "mimeType": metadata.get("content_type") or "application/octet-stream",
                "text": _text(request_body),
            }
        entries.append({
            "startedDateTime": event.get("ts") or datetime.now(timezone.utc).isoformat(),
            "time": elapsed,
            "request": request_record,
            "response": {
                "status": int(event.get("status") or 0),
                "statusText": "",
                "httpVersion": "HTTP/1.1",
                "headers": _headers(response_headers),
                "cookies": response_metadata.get("cookies", []),
                "content": {
                    "size": response_size,
                    "mimeType": response_metadata.get("headers", {}).get("content-type", "application/octet-stream"),
                    "text": _text(response),
                },
                "redirectURL": "",
                "headersSize": -1,
                "bodySize": response_size,
            },
            "cache": {},
            "timings": {"send": 0, "wait": elapsed, "receive": 0},
            "_eventId": event.get("event_id"),
            "_runId": event.get("run_id"),
            "_actor": event.get("actor"),
            "_fieldAccess": metadata.get("field_access"),
            "_gatewayVerdict": event.get("gateway_verdict"),
            "_gatewayReason": event.get("gateway_reason"),
        })
    document = {
        "log": {
            "version": "1.2",
            "creator": {"name": "HK261 Stateful Safety Gateway", "version": "1.0"},
            "entries": entries,
        }
    }
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(document, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return output
