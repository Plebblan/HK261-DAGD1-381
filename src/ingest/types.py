"""Common record produced by every ingest adapter."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class ImportedResponse:
    status: int | None
    headers: list[dict[str, str]]
    cookies: list[dict[str, Any]]
    body: bytes
    value: Any  # decoded body (parsed JSON, text, or a base64 wrapper)


@dataclass(frozen=True)
class ImportedExchange:
    """One request/response pair exactly as captured: nothing redacted yet.

    Adapters are pure parsers. They never attribute actors, redact, hash or
    touch the store; the shared stage does that.
    """

    index: int
    method: str
    scheme: str
    host: str  # host[:port]
    path: str
    query: str  # raw, unredacted
    request_headers: list[dict[str, str]]
    request_cookies: list[dict[str, Any]]
    request_body: bytes
    request_value: Any
    request_mime: str | None
    response: ImportedResponse | None = None
    started: str | None = None
    elapsed_ms: float | None = None
    timings: dict[str, Any] = field(default_factory=dict)
