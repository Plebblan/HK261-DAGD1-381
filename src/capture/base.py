"""Small shared types for gateway-mediated browser capture."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Awaitable, Callable, Mapping


@dataclass(frozen=True)
class CaptureResponse:
    """Response returned by the gateway sender for one browser request."""

    status: int
    headers: Mapping[str, str]
    body: bytes


@dataclass
class CaptureExchange:
    """In-memory request and response used to build a redacted HAR entry."""

    started_at: str                          # ISO-8601 time the request was sent
    elapsed_ms: float                        # time until the response was complete
    method: str
    url: str
    request_headers: dict[str, str]
    request_body: bytes | None
    status: int
    response_headers: dict[str, str]
    response_body: bytes


# Sends (method, url, headers, body) through the gateway and returns its response.
GatewaySender = Callable[[str, str, dict[str, str], bytes | None], Awaitable[CaptureResponse]]
# Receives every finished exchange, for example to build the HAR.
ExchangeObserver = Callable[[CaptureExchange], None]

__all__ = ["CaptureExchange", "CaptureResponse", "ExchangeObserver", "GatewaySender"]
