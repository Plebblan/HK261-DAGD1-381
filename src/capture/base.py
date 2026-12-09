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

    started_at: str
    elapsed_ms: float
    method: str
    url: str
    request_headers: dict[str, str]
    request_body: bytes | None
    status: int
    response_headers: dict[str, str]
    response_body: bytes


GatewaySender = Callable[[str, str, dict[str, str], bytes | None], Awaitable[CaptureResponse]]
ExchangeObserver = Callable[[CaptureExchange], None]

__all__ = ["CaptureExchange", "CaptureResponse", "ExchangeObserver", "GatewaySender"]
