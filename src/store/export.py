"""Interchange helpers. Database access remains behind :class:`Store`."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any, Iterable

from .store import Store


def export_jsonl(rows: Iterable[dict[str, Any]], *, path: str | Path) -> None:
    """Write rows as newline-delimited JSON."""
    with Path(path).open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, separators=(",", ":"), default=str) + "\n")


def export_run_jsonl(store: Store, *, run_id: str, path: str | Path, **filters: Any) -> None:
    export_jsonl(store.get_events(run_id=run_id, **filters), path=path)


def export_har(store: Store, *, run_id: str, path: str | Path, **filters: Any) -> None:
    """Export forwarded or imported traffic as HAR 1.2, preserving trace metadata."""
    entries = []
    for event in store.get_events(run_id=run_id, **filters):
        if event.get("gateway_verdict") not in {"forwarded", "imported"}:
            continue
        request = event.get("request_redacted") or {}
        response = event.get("response_redacted") or {}
        headers = request.get("headers", []) if isinstance(request, dict) else []
        response_headers = response.get("headers", []) if isinstance(response, dict) else []
        header_list = _har_headers(headers)
        response_header_list = _har_headers(response_headers)
        request_record: dict[str, Any] = {
            "method": event.get("method") or "GET",
            "url": _url(event),
            "httpVersion": "HTTP/1.1",
            "cookies": _har_cookies(header_list, "cookie"),
            "headers": header_list,
            "queryString": _query(event.get("query")),
            "headersSize": -1,
            "bodySize": -1,
        }
        if isinstance(request, dict) and "body" in request:
            body = request["body"]
            content_type = _header_value(header_list, "content-type") or "application/json"
            request_record["postData"] = {
                "mimeType": content_type,
                "text": body if isinstance(body, str) else json.dumps(body, ensure_ascii=False, default=str),
            }
        entries.append({
            "startedDateTime": event.get("ts") or datetime.now(timezone.utc).isoformat(),
            "time": 0,
            "request": request_record,
            "response": {
                "status": event.get("status") or 0,
                "statusText": "",
                "httpVersion": "HTTP/1.1",
                "cookies": _har_cookies(response_header_list, "set-cookie"),
                "headers": response_header_list,
                "content": {
                    "size": -1,
                    "mimeType": _header_value(response_header_list, "content-type") or "application/json",
                    "text": (response.get("body") if isinstance(response, dict) and isinstance(response.get("body"), str) else json.dumps(response.get("body"), ensure_ascii=False, default=str)) if isinstance(response, dict) and "body" in response else "",
                },
                "redirectURL": "",
                "headersSize": -1,
                "bodySize": -1,
            },
            "cache": {}, "timings": {"send": 0, "wait": 0, "receive": 0},
            "_actor": event.get("actor"), "_fieldAccess": event.get("metadata", {}).get("field_access"),
            "_eventId": event.get("event_id"), "_gatewayVerdict": event.get("gateway_verdict"),
        })
    document = {"log": {"version": "1.2", "creator": {"name": "HK261-DAGD1-381", "version": "0.1"}, "entries": entries}}
    Path(path).write_text(json.dumps(document, ensure_ascii=False, indent=2, default=str), encoding="utf-8")


def _url(event: dict[str, Any]) -> str:
    scheme = event.get("metadata", {}).get("scheme", "https")
    host = event.get("host") or ""
    path = event.get("path") or "/"
    query = event.get("query")
    return f"{scheme}://{host}{path}" + (f"?{query}" if query else "")


def _query(value: str | None) -> list[dict[str, str]]:
    if not value:
        return []
    from urllib.parse import parse_qsl
    return [{"name": key, "value": item} for key, item in parse_qsl(value, keep_blank_values=True)]


def _har_headers(value: Any) -> list[dict[str, str]]:
    if isinstance(value, dict):
        return [{"name": str(key), "value": str(item)} for key, item in value.items()]
    if isinstance(value, list):
        return [dict(name=str(item.get("name", "")), value=str(item.get("value", ""))) for item in value if isinstance(item, dict)]
    return []


def _header_value(headers: list[dict[str, str]], name: str) -> str | None:
    for header in headers:
        if header["name"].lower() == name:
            return header["value"]
    return None


def _har_cookies(headers: list[dict[str, str]], name: str) -> list[dict[str, str]]:
    cookies: list[dict[str, str]] = []
    for header in headers:
        if header["name"].lower() != name:
            continue
        parsed = SimpleCookie()
        try:
            parsed.load(header["value"])
        except Exception:
            continue
        cookies.extend({"name": cookie.key, "value": cookie.value} for cookie in parsed.values())
    return cookies
