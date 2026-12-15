"""In-process GatewayClient: the sole outbound HTTP path of the system."""

from __future__ import annotations

from src.client.egress_guard import EgressViolation
from src.client.gateway_client import (
    AdmissionError,
    AdmissionToken,
    AuditFailureError,
    ClientResponse,
    GatewayBlockedError,
    GatewayClient,
    StepContext,
)

__all__ = [
    "AdmissionError",
    "AdmissionToken",
    "AuditFailureError",
    "ClientResponse",
    "EgressViolation",
    "GatewayBlockedError",
    "GatewayClient",
    "StepContext",
]
