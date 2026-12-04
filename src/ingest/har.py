"""HAR (JSON or XML) adapter: bytes on disk -> ``ImportedExchange`` records.

Pure parser. Defensive limits, no execution, no store access, no actor
attribution and no redaction. A file that carries lab-only labels is rejected
whole, because a capture that leaks harness knowledge would contaminate every
stage that reads it (see architecture §7 and §13).
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import math
import re
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlencode, urlsplit

from .har_xml import HarXmlError, convert_xml_to_json
from .types import ImportedExchange, ImportedResponse

DEFAULT_MAX_FILE_BYTES = 50_000_000
DEFAULT_MAX_ENTRIES = 100_000
DEFAULT_MAX_BODY_BYTES = 2_000_000
MAX_URL_CHARS = 16_384
MAX_HEADER_BYTES = 131_072

# Extension fields the lab recorder used to write. None may appear in a HAR.
_LAB_FIELD = re.compile(
    r"^_(actor|operationid|workflowid|sequenceid|stepindex|stepidx|caseid|case_id"
    r"|fieldaccess|expected\w*|groundtruth\w*|lab\w*)$",
    re.IGNORECASE,
)
_LAB_HEADER_PREFIX = "x-lab-"


class HarImportError(ValueError):
    """The HAR input is invalid or exceeds the import limits."""


class LabLabelError(HarImportError):
    """The HAR carries lab-only headers or fields and must not be ingested."""


# --------------------------------------------------------------- field helpers
def _pairs(value: Any) -> list[tuple[str, str]]:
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
    if value is None:
        return []
    if not isinstance(value, list):
        raise HarImportError("HAR headers must be an array")
    result = []
    total = 0
    for item in value:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str):
            raise HarImportError("HAR header entries must contain a string name")
        header = {"name": item["name"], "value": str(item.get("value", ""))}
        total += len(header["name"].encode("utf-8")) + len(header["value"].encode("utf-8"))
        if total > MAX_HEADER_BYTES:
            raise HarImportError("HAR headers exceed the per-entry size limit")
        result.append(header)
    return result


def _cookies(value: Any) -> list[dict[str, Any]]:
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


def _content_bytes(content: Any, *, params: Any = None, max_body_bytes: int) -> tuple[bytes, Any]:
    if content is None:
        if not params:
            return b"", None
        raw = urlencode(_pairs(params)).encode("utf-8")
        value: Any = raw.decode("utf-8")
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
    mime = _mime(content)
    if isinstance(value, str) and mime and (mime == "application/json" or mime.endswith("+json")):
        try:
            value = json.loads(value)
        except json.JSONDecodeError:
            pass
    return raw, value


def _mime(content: Any) -> str | None:
    if not isinstance(content, dict):
        return None
    mime = str(content.get("mimeType", "")).split(";", 1)[0].strip().lower()
    return mime or None


def _url_fields(request: Mapping[str, Any]) -> tuple[str, str, str, str]:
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
    return parsed.scheme.lower(), host, parsed.path or "/", query


def _optional_text(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


def _optional_int(value: Any) -> int | None:
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def _optional_float(value: Any) -> float | None:
    try:
        number = float(value) if value is not None else None
        return number if number is not None and math.isfinite(number) else None
    except (TypeError, ValueError):
        return None


# ------------------------------------------------------------ lab rejection
def find_lab_labels(entries: list[Any]) -> dict[str, list[int]]:
    """Map each lab-only header/field *name* to the entry indices carrying it.

    Names only, never values, so the rejection message cannot leak content.
    """
    found: dict[str, list[int]] = {}

    def note(name: str, index: int) -> None:
        found.setdefault(name, []).append(index)

    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            continue
        request = entry.get("request") if isinstance(entry.get("request"), dict) else {}
        response = entry.get("response") if isinstance(entry.get("response"), dict) else {}
        for scope in (entry, request, response):
            for key in scope:
                if isinstance(key, str) and _LAB_FIELD.match(key):
                    note(f"field:{key}", index)
        for part in (request, response):
            headers = part.get("headers")
            if isinstance(headers, list):
                for header in headers:
                    name = header.get("name") if isinstance(header, dict) else None
                    if isinstance(name, str) and name.lower().startswith(_LAB_HEADER_PREFIX):
                        note(f"header:{name.lower()}", index)
    return found


def _reject_lab_labels(entries: list[Any]) -> None:
    found = find_lab_labels(entries)
    if not found:
        return
    detail = "; ".join(
        f"{name} (entries {sorted(set(idx))[:5]}{'...' if len(set(idx)) > 5 else ''})"
        for name, idx in sorted(found.items())
    )
    raise LabLabelError(
        "HAR carries lab-only labels and is rejected; re-record without them: " + detail
    )


# --------------------------------------------------------------------- parse
def _read_har_json(data: bytes, *, max_entries: int) -> dict[str, Any]:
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


def _exchange(entry: Any, index: int, max_body_bytes: int) -> ImportedExchange:
    if not isinstance(entry, dict):
        raise HarImportError(f"HAR entry {index} must be an object")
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
    post = request.get("postData")
    if post is not None and not isinstance(post, dict):
        raise HarImportError(f"HAR entry {index} postData must be an object")
    req_bytes, req_value = _content_bytes(
        post, params=post.get("params") if post else None, max_body_bytes=max_body_bytes
    )

    parsed_response = None
    if response is not None:
        content = response.get("content")
        res_bytes, res_value = _content_bytes(content, max_body_bytes=max_body_bytes)
        parsed_response = ImportedResponse(
            status=_optional_int(response.get("status")),
            headers=_headers(response.get("headers")),
            cookies=_cookies(response.get("cookies")),
            body=res_bytes,
            value=res_value,
        )
    timings = entry.get("timings")
    return ImportedExchange(
        index=index,
        method=method.strip().upper(),
        scheme=scheme,
        host=host,
        path=path,
        query=query,
        request_headers=_headers(request.get("headers")),
        request_cookies=_cookies(request.get("cookies")),
        request_body=req_bytes,
        request_value=req_value,
        request_mime=_mime(post),
        response=parsed_response,
        started=_optional_text(entry.get("startedDateTime")),
        elapsed_ms=_optional_float(entry.get("time")),
        timings=timings if isinstance(timings, dict) else {},
    )


def parse_har_file(
    path: str | Path,
    *,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_entries: int = DEFAULT_MAX_ENTRIES,
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
) -> tuple[list[ImportedExchange], str, str]:
    """Parse a JSON or XML HAR. Returns (exchanges, source_format, sha256 of the file).

    Format comes from content, not extension. Raises ``HarImportError`` (or
    ``LabLabelError``) before returning anything, so callers never see a
    partially parsed file.
    """
    if min(max_file_bytes, max_entries, max_body_bytes) <= 0:
        raise ValueError("HAR import limits must be positive")
    source = Path(path)
    if source.stat().st_size > max_file_bytes:
        raise HarImportError(f"HAR exceeds the {max_file_bytes}-byte file limit")
    raw = source.read_bytes()
    if len(raw) > max_file_bytes:
        raise HarImportError(f"HAR exceeds the {max_file_bytes}-byte file limit")
    digest = hashlib.sha256(raw).hexdigest()

    marker = raw.lstrip(b"\xef\xbb\xbf\x00\t\r\n ")[:1]
    if marker == b"<":
        converted = convert_xml_to_json(source, max_bytes=max_file_bytes, max_entries=max_entries)
        if not isinstance(converted, dict):
            raise HarImportError("XML converter did not return a JSON HAR object")
        blob = json.dumps(converted, ensure_ascii=False).encode("utf-8")
        if len(blob) > max_file_bytes:
            raise HarImportError(f"converted HAR exceeds the {max_file_bytes}-byte file limit")
        document, fmt = _read_har_json(blob, max_entries=max_entries), "xml"
    elif marker in {b"{", b"["}:
        document, fmt = _read_har_json(raw, max_entries=max_entries), "json"
    else:
        raise HarImportError("unknown HAR format; expected JSON or XML content")

    entries = document["log"]["entries"]
    _reject_lab_labels(entries)
    return [_exchange(e, i, max_body_bytes) for i, e in enumerate(entries)], fmt, digest


__all__ = [
    "DEFAULT_MAX_BODY_BYTES",
    "DEFAULT_MAX_ENTRIES",
    "DEFAULT_MAX_FILE_BYTES",
    "HarImportError",
    "HarXmlError",
    "LabLabelError",
    "find_lab_labels",
    "parse_har_file",
]
