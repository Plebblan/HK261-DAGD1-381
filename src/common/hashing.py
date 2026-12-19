"""Utilities for deterministic hashing and canonicalization."""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any


def sha256_hex(data: bytes) -> str:
    """Return the SHA-256 hex digest for raw bytes."""
    return hashlib.sha256(data).hexdigest()


def canonical_fingerprint(value: Any) -> str:
    """Return a stable JSON representation suitable for deduplicating content."""
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)
    return sha256_hex(encoded.encode("utf-8"))


def response_hash(payload: bytes | str | None) -> str:
    """Hash a response body while tolerating missing payload data."""
    if payload is None:
        return sha256_hex(b"")
    if isinstance(payload, str):
        payload = payload.encode("utf-8")
    return sha256_hex(payload)


def keyed_hash(value: Any, key: bytes) -> str:
    """HMAC-SHA-256 of a value's canonical text; equal values give equal hashes only under the same key.

    The key is per run and never stored, so a low-entropy value cannot be recovered from the hash.
    """
    text = value if isinstance(value, str) else json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)
    return hmac.new(key, text.encode("utf-8"), hashlib.sha256).hexdigest()
