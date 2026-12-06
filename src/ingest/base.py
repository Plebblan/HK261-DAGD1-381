"""Shared ingestion contract, format detection, hash-before-redact, and store import."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


class IngestError(ValueError):
    """Raised when an imported capture is malformed, oversized, or contains lab labels."""


@dataclass(frozen=True)
class ImportedExchange:
    """Common intermediate record produced by all capture format adapters."""

    method: str
    url: str
    request_headers: dict[str, str] = field(default_factory=dict)
    request_body: bytes | str | None = None
    response_status: int | None = None
    response_headers: dict[str, str] = field(default_factory=dict)
    response_body: bytes | str | None = None
    timestamp: str | None = None
    source_file: str | None = None
    ordinal: int | None = None


@dataclass(frozen=True)
class IngestReport:
    """Summary of an ingestion run including HAR coverage and rejected entries."""

    total_entries: int = 0
    imported_count: int = 0
    rejected_count: int = 0
    unattributed_count: int = 0
    operations_observed: tuple[str, ...] = ()
    actors_observed: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()


def detect_format(path: Path) -> str:
    """Sniff capture file format ('har' | 'burp_xml') or raise IngestError."""
    raise NotImplementedError("detect_format is not implemented yet.")


def ingest_file(
    path: Path,
    *,
    store: Any,
    inventory: Any,
    spec: Any = None,
    run_id: str,
) -> IngestReport:
    """Parse, validate, hash-before-redact, attribute actor, and store imported events."""
    raise NotImplementedError("ingest_file is not implemented yet.")
