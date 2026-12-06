"""Pure, syntax-only request canonicalization and pre-redaction hashing."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Mapping

from src.common.types import GatewayRequest


class NormalizationError(ValueError):
    """Raised when a raw request fails canonicalization (non_canonical)."""


@dataclass(frozen=True)
class NormalizedRequest:
    """Canonicalized GatewayRequest with pre-redaction hashes and canonical URL."""

    gateway_request: GatewayRequest
    canonical_url: str
    query: str = ""
    raw_body_hash: str = ""
    request_fingerprint: str = ""
    headers_lower: dict[str, str] = field(default_factory=dict)


def canonicalize_host(host: str, scheme: str = "https") -> str:
    """Lowercase host, strip default port for scheme, and reject userinfo."""
    raise NotImplementedError("canonicalize_host is not implemented yet.")


def canonicalize_path(path: str) -> str:
    """Validate path syntax and reject dot segments, encoded variants, null bytes, and control chars."""
    raise NotImplementedError("canonicalize_path is not implemented yet.")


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
    """Canonicalize request fields and compute raw-body hash and fingerprint before redaction."""
    raise NotImplementedError("normalize_request is not implemented yet.")
