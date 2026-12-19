"""Pure, syntax-only request canonicalization and pre-redaction hashing."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any, Mapping

from src.common.types import GatewayRequest


class NormalizationError(ValueError):
    """Raised when a raw request fails canonicalization (non_canonical)."""


@dataclass(frozen=True)
class NormalizedRequest:
    """Canonicalized GatewayRequest with pre-redaction hashes and canonical URL."""

    gateway_request: GatewayRequest
    canonical_url: str                       # scheme://host[:port]/path[?query]
    query: str = ""                          # query string as received, without "?"
    raw_body_hash: str = ""                  # SHA-256 of the body bytes before redaction
    request_fingerprint: str = ""            # SHA-256 of the canonical fingerprint JSON
    headers_lower: dict[str, str] = field(default_factory=dict)   # lower-cased names, lab headers removed


def canonicalize_host(host: str, scheme: str = "https") -> str:
    """Lowercase a host and strip the scheme's default port."""
    if not isinstance(host, str):
        raise NormalizationError("non_canonical")
    value = host.strip()
    scheme_lower = str(scheme).strip().lower()
    if not value or scheme_lower not in {"http", "https"}:
        raise NormalizationError("non_canonical")
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
        raise NormalizationError("non_canonical")
    if "@" in value or "/" in value or "\\" in value or "#" in value or "?" in value:
        raise NormalizationError("non_canonical")
    if any(char.isspace() for char in value):
        raise NormalizationError("non_canonical")
    if value.startswith("["):
        close = value.find("]")
        if close < 0:
            raise NormalizationError("non_canonical")
        address = value[:close + 1]
        remainder = value[close + 1:]
        if remainder:
            if not remainder.startswith(":") or not remainder[1:].isdigit():
                raise NormalizationError("non_canonical")
            port = int(remainder[1:])
            if port < 1 or port > 65535:
                raise NormalizationError("non_canonical")
            if (scheme_lower == "http" and port == 80) or (scheme_lower == "https" and port == 443):
                return address.lower()
            return f"{address.lower()}:{port}"
        return address.lower()
    if value.count(":") > 1:
        raise NormalizationError("non_canonical")
    if ":" in value:
        address, port_text = value.rsplit(":", 1)
        if not address or not port_text.isdigit():
            raise NormalizationError("non_canonical")
        port = int(port_text)
        if port < 1 or port > 65535:
            raise NormalizationError("non_canonical")
        if (scheme_lower == "http" and port == 80) or (scheme_lower == "https" and port == 443):
            return address.lower()
        return f"{address.lower()}:{port}"
    return value.lower()


def canonicalize_path(path: str) -> str:
    """Validate URL path syntax without rewriting ordinary escapes."""
    if not isinstance(path, str):
        raise NormalizationError("non_canonical")
    raw = path.split("?", 1)[0]
    if "#" in raw:
        raise NormalizationError("non_canonical")
    if raw.startswith("//"):
        raise NormalizationError("non_canonical")
    if "\\" in raw:
        raise NormalizationError("non_canonical")
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in raw):
        raise NormalizationError("non_canonical")
    lowered = raw.lower()
    if "%25" in lowered or re.search(r"%(?:2e|2f|5c|00)", lowered):
        raise NormalizationError("non_canonical")
    idx = 0
    while idx < len(raw):
        if raw[idx] == "%":
            if idx + 2 >= len(raw):
                raise NormalizationError("non_canonical")
            hex_part = raw[idx + 1:idx + 3]
            if not re.fullmatch(r"[0-9A-Fa-f]{2}", hex_part):
                raise NormalizationError("non_canonical")
            byte_value = int(hex_part, 16)
            if byte_value < 0x20 or byte_value == 0x7F:
                raise NormalizationError("non_canonical")
            idx += 3
        else:
            idx += 1
    value = "/" + raw.strip("/")
    for segment in value.split("/"):
        if not segment:
            continue
        decoded = re.sub(
            r"%([0-9A-Fa-f]{2})",
            lambda match: chr(int(match.group(1), 16)),
            segment,
        )
        if decoded in {".", ".."}:
            raise NormalizationError("non_canonical")
    return value or "/"


def normalize_request(
    *,
    method: str,
    scheme: str,
    host: str,
    path: str,
    query: str = "",
    headers: Mapping[str, str] | None = None,
    body: bytes | str | None = None,
    actor: str | None = None,
    origin: str = "system",
    run_id: str | None = None,
) -> NormalizedRequest:
    """Canonicalize fields and hash exact bytes before redaction.

    Fingerprint canonical JSON layout:
    ``{"method":...,"host":...,"path":...,"query_pairs":[[key,value],...],
    "raw_body_hash":...}``, with sorted keys, no whitespace, and UTF-8
    encoding. Query pairs are sorted by raw key and raw value.
    """
    method_upper = str(method).strip().upper()
    if method_upper not in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}:
        raise NormalizationError("non_canonical")
    scheme_lower = str(scheme).strip().lower()
    if scheme_lower not in {"http", "https"}:
        raise NormalizationError("non_canonical")
    canonical_host = canonicalize_host(host, scheme_lower)
    canonical_path = canonicalize_path(path)
    query_text = str(query or "")
    if query_text.startswith("?"):
        query_text = query_text[1:]
    if "#" in query_text or any(ord(char) < 0x20 or ord(char) == 0x7F for char in query_text):
        raise NormalizationError("non_canonical")
    query_pairs: list[list[str]] = []
    if query_text:
        for pair in query_text.split("&"):
            key, separator, value = pair.partition("=")
            query_pairs.append([key, value if separator else ""])
    query_pairs.sort(key=lambda pair: (pair[0], pair[1]))
    headers_lower: dict[str, str] = {}
    content_length_values: set[str] = set()
    transfer_encoding_seen = False
    if headers is not None:
        for name, value in headers.items():
            name_text = str(name).strip()
            if not name_text or any(ord(char) < 0x20 or ord(char) == 0x7F or char.isspace() for char in name_text):
                raise NormalizationError("non_canonical")
            lower_name = name_text.lower()
            if lower_name.startswith("x-lab-") or lower_name.startswith("x-runtrace-") or lower_name == "x-range-approval":
                continue
            value_text = str(value)
            if lower_name == "content-length":
                content_length_values.add(value_text.strip())
            elif lower_name == "transfer-encoding":
                transfer_encoding_seen = True
            if lower_name in headers_lower:
                if lower_name == "content-length":
                    continue
                raise NormalizationError("non_canonical")
            headers_lower[lower_name] = value_text
    if len(content_length_values) > 1:
        raise NormalizationError("non_canonical")
    if content_length_values and transfer_encoding_seen:
        raise NormalizationError("non_canonical")
    if body is None:
        body_bytes = b""
    elif isinstance(body, bytes):
        body_bytes = body
    elif isinstance(body, str):
        body_bytes = body.encode("utf-8")
    else:
        raise NormalizationError("non_canonical")
    raw_body_hash = hashlib.sha256(body_bytes).hexdigest()
    fingerprint_payload: dict[str, Any] = {
        "method": method_upper,
        "host": canonical_host,
        "path": canonical_path,
        "query_pairs": query_pairs,
        "raw_body_hash": raw_body_hash,
    }
    fingerprint_bytes = json.dumps(
        fingerprint_payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    request_fingerprint = hashlib.sha256(fingerprint_bytes).hexdigest()
    canonical_url = f"{scheme_lower}://{canonical_host}{canonical_path}"
    if query_text:
        canonical_url += "?" + query_text
    gateway_request = GatewayRequest(
        method=method_upper,
        host=canonical_host,
        path=canonical_path,
        headers=headers_lower,
        body=body,
        actor=actor,
        origin=origin,
        run_id=run_id,
    )
    return NormalizedRequest(
        gateway_request=gateway_request,
        canonical_url=canonical_url,
        query=query_text,
        raw_body_hash=raw_body_hash,
        request_fingerprint=request_fingerprint,
        headers_lower=headers_lower,
    )
