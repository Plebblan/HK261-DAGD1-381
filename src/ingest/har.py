"""HAR 1.2 adapter producing ImportedExchange records."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from src.ingest.base import ImportedExchange, IngestError


def parse_har(
    path: Path,
    *,
    max_bytes: int = 50 * 1024 * 1024,
) -> list[ImportedExchange]:
    """Parse a HAR JSON file defensively into ImportedExchange records."""
    raise NotImplementedError("parse_har is not implemented yet.")
