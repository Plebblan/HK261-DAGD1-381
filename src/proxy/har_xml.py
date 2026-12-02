"""Convert common XML HAR exports into the HAR 1.2 JSON structure."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from defusedxml import ElementTree


class HarXmlError(ValueError):
    """The XML document cannot be represented as a HAR log."""


def _name(element: Any) -> str:
    return str(element.tag).rsplit("}", 1)[-1].lower()


def _child(element: Any, name: str) -> Any | None:
    return next((item for item in list(element) if _name(item) == name.lower()), None)


def _first_child(element: Any, *names: str) -> Any | None:
    for name in names:
        found = _child(element, name)
        if found is not None:
            return found
    return None


def _children(element: Any, name: str) -> list[Any]:
    return [item for item in list(element) if _name(item) == name.lower()]


def _text(element: Any | None, default: str = "") -> str:
    if element is None:
        return default
    return "".join(element.itertext()).strip()


def _name_value_pairs(parent: Any | None, item_name: str) -> list[dict[str, str]]:
    if parent is None:
        return []
    output = []
    for item in _children(parent, item_name):
        name = item.attrib.get("name") or _text(_child(item, "name"))
        value = item.attrib.get("value") or _text(_child(item, "value"), _text(item))
        output.append({"name": name, "value": value})
    return output


def _headers(parent: Any | None) -> list[dict[str, str]]:
    if parent is None:
        return []
    output = []
    for item in _children(parent, "header"):
        name = item.attrib.get("name") or _text(_child(item, "name"))
        value_node = _child(item, "value")
        value = item.attrib.get("value") or _text(value_node, _text(item) if value_node is None else "")
        if not name:
            continue
        output.append({"name": name, "value": value})
    return output


def _cookies(parent: Any | None) -> list[dict[str, Any]]:
    if parent is None:
        return []
    output = []
    for item in _children(parent, "cookie"):
        cookie: dict[str, Any] = {
            "name": item.attrib.get("name") or _text(_child(item, "name")),
            "value": item.attrib.get("value") or _text(_child(item, "value")),
        }
        for field in ("path", "domain", "expires", "httpOnly", "secure", "sameSite"):
            node = _first_child(item, field.lower(), field)
            value = item.attrib.get(field) or _text(node)
            if value:
                cookie[field] = value
        output.append(cookie)
    return output


def _request(node: Any) -> dict[str, Any]:
    output: dict[str, Any] = {
        "method": _text(_child(node, "method"), node.attrib.get("method", "GET")),
        "url": _text(_child(node, "url"), node.attrib.get("url", "")),
        "httpVersion": _text(_child(node, "httpversion"), "HTTP/1.1"),
        "headers": _headers(_child(node, "headers")),
        "cookies": _cookies(_child(node, "cookies")),
        "queryString": _name_value_pairs(_child(node, "querystring"), "param"),
        "headersSize": _integer(_text(_child(node, "headerssize")), -1),
        "bodySize": _integer(_text(_child(node, "bodysize")), -1),
    }
    post_data = _first_child(node, "postdata", "body")
    if post_data is not None:
        post: dict[str, Any] = {}
        mime = post_data.attrib.get("mimeType") or post_data.attrib.get("mimetype") or _text(_child(post_data, "mimetype"))
        if mime:
            post["mimeType"] = mime
        text_node = _child(post_data, "text")
        body = _text(text_node, _text(post_data) if text_node is None else "")
        if body:
            post["text"] = body
        encoding = post_data.attrib.get("encoding") or (text_node.attrib.get("encoding") if text_node is not None else None)
        if encoding:
            post["encoding"] = encoding
        params = _name_value_pairs(_child(post_data, "params"), "param")
        if params:
            post["params"] = params
        output["postData"] = post
    return output


def _response(node: Any) -> dict[str, Any]:
    status_value = _text(_child(node, "status"), node.attrib.get("status", "0"))
    status = _integer(status_value.split()[0] if status_value else "0", 0)
    content_node = _child(node, "content")
    content: dict[str, Any] = {"size": _integer(_text(_child(content_node, "size")) if content_node is not None else "", -1)}
    if content_node is not None:
        mime = content_node.attrib.get("mimeType") or content_node.attrib.get("mimetype") or _text(_child(content_node, "mimetype"))
        if mime:
            content["mimeType"] = mime
        text_node = _child(content_node, "text")
        body = _text(text_node, _text(content_node) if text_node is None else "")
        if body:
            content["text"] = body
        encoding = content_node.attrib.get("encoding") or (text_node.attrib.get("encoding") if text_node is not None else None)
        if encoding:
            content["encoding"] = encoding
        compression = _text(_child(content_node, "compression"))
        if compression:
            content["compression"] = _integer(compression, 0)
    return {
        "status": status,
        "statusText": _text(_child(node, "statustext")),
        "httpVersion": _text(_child(node, "httpversion"), "HTTP/1.1"),
        "headers": _headers(_child(node, "headers")),
        "cookies": _cookies(_child(node, "cookies")),
        "content": content,
        "redirectURL": _text(_child(node, "redirecturl")),
        "headersSize": _integer(_text(_child(node, "headerssize")), -1),
        "bodySize": _integer(_text(_child(node, "bodysize")), -1),
    }


def _integer(value: str, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _entry(node: Any) -> dict[str, Any]:
    request_node = _child(node, "request")
    response_node = _child(node, "response")
    if request_node is None or response_node is None:
        raise HarXmlError("each XML HAR entry must contain request and response elements")
    output: dict[str, Any] = {
        "startedDateTime": _text(_child(node, "starteddatetime")),
        "time": _number(_text(_child(node, "time")), 0),
        "request": _request(request_node),
        "response": _response(response_node),
        "cache": {},
        "timings": {},
    }
    timings = _child(node, "timings")
    if timings is not None:
        output["timings"] = {
            _name(item): _number(_text(item), -1)
            for item in list(timings)
        }
    for extension in ("_actor", "_fieldAccess", "_workflowId", "_sequenceId", "_stepIndex", "_operationId", "_caseId"):
        extension_node = _child(node, extension.lower())
        if extension_node is not None:
            output[extension] = _scalar(extension_node.attrib.get("value", _text(extension_node)))
    return output


def _number(value: str, default: float) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _scalar(value: str) -> Any:
    if value.lower() in {"true", "false"}:
        return value.lower() == "true"
    try:
        return json.loads(value)
    except (json.JSONDecodeError, TypeError):
        return value


def parse_xml_har(path: str | Path, *, max_bytes: int = 50_000_000, max_entries: int = 100_000) -> dict[str, Any]:
    """Safely parse common XML HAR exports without resolving entities."""
    source = Path(path)
    size = source.stat().st_size
    if size > max_bytes:
        raise HarXmlError(f"XML HAR exceeds the {max_bytes}-byte file limit")
    try:
        root = ElementTree.parse(source).getroot()
    except Exception as exc:
        raise HarXmlError(f"invalid or unsafe XML HAR: {exc}") from exc
    entry_nodes = []
    for node in root.iter():
        if _name(node) in {"entry", "transaction", "httptransaction"} and _child(node, "request") is not None:
            entry_nodes.append(node)
    if not entry_nodes:
        raise HarXmlError("XML document contains no HAR-style request entries")
    if len(entry_nodes) > max_entries:
        raise HarXmlError(f"XML HAR exceeds the {max_entries}-entry limit")
    log = _first_child(root, "log")
    if log is None:
        log = root
    version = _text(_child(log, "version"), "1.2")
    creator_node = _child(log, "creator")
    creator = {"name": "XML HAR converter", "version": "1"}
    if creator_node is not None:
        creator = {
            "name": _text(_child(creator_node, "name"), creator_node.attrib.get("name", "XML HAR converter")),
            "version": _text(_child(creator_node, "version"), creator_node.attrib.get("version", "1")),
        }
    return {"log": {"version": version, "creator": creator, "entries": [_entry(node) for node in entry_nodes]}}


def convert_xml_to_json(
    xml_path: str | Path,
    json_path: str | Path | None = None,
    *,
    max_bytes: int = 50_000_000,
    max_entries: int = 100_000,
) -> dict[str, Any] | Path:
    """Convert XML HAR to a JSON HAR mapping, optionally writing it to disk."""
    document = parse_xml_har(xml_path, max_bytes=max_bytes, max_entries=max_entries)
    if json_path is None:
        return document
    output = Path(json_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(document, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return output
