"""Sole HTTP client of the system: normalize -> decide -> admission -> write-ahead -> send -> commit."""

from __future__ import annotations

import http.client
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

from src.common.types import VerdictRecord
from src.gateway.engine import decide
from src.proxy.normalizer import NormalizedRequest, normalize_request


class GatewayBlockedError(RuntimeError):
    """Raised or signaled when the gateway policy blocks an outbound request."""


class AuditFailureError(RuntimeError):
    """Raised when write-ahead audit commit fails; prevents outbound send (fail closed)."""


@dataclass(frozen=True)
class AdmissionToken:
    """Single-use admission token issued after gateway decide() returns forwarded."""

    token_id: str
    event_id: str
    run_id: str
    verdict: VerdictRecord
    issued_at: str


@dataclass(frozen=True)
class ClientResponse:
    """Response returned by GatewayClient after response-side audit commit."""

    status: int
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    gateway_verdict: str = "forwarded"
    event_id: str | None = None
    response_hash: str | None = None
    error: str | None = None


class GatewayClient:
    """In-process TLS HTTP client enforcing gateway policy, write-ahead audit, and no redirects."""

    def __init__(
        self,
        *,
        base_url: str,
        allowlist: Mapping[str, Any],
        config: Mapping[str, Any],
        store_writer: Any = None,
        tls_trust_path: Path | None = None,
    ) -> None:
        self.base_url = base_url
        self.allowlist = allowlist
        self.config = config
        self.store_writer = store_writer
        self.tls_trust_path = tls_trust_path

    def request(
        self,
        method: str,
        path: str,
        *,
        query: str = "",
        headers: Mapping[str, str] | None = None,
        body: bytes | str | None = None,
        actor: str | None = None,
        run_id: str | None = None,
        workflow_id: str | None = None,
        sequence_id: str | None = None,
        step_idx: int | None = None,
    ) -> ClientResponse:
        """Execute normalize -> decide -> write-ahead -> send -> response-commit."""
        raise NotImplementedError("GatewayClient.request is not implemented yet.")

    def _send_with_admission(
        self,
        normalized: NormalizedRequest,
        admission: AdmissionToken,
    ) -> tuple[int, dict[str, str], bytes]:
        """Send an HTTP request without following redirects; requires an AdmissionToken."""
        raise NotImplementedError("GatewayClient._send_with_admission is not implemented yet.")
