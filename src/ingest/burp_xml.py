"""Burp Suite XML export adapter using defusedxml."""

from __future__ import annotations

import base64
from pathlib import Path
from typing import Any

import defusedxml.ElementTree as ET

from src.ingest.base import ImportedExchange, IngestError


def parse_burp_xml(
    path: Path,
    *,
    max_bytes: int = 50 * 1024 * 1024,
) -> list[ImportedExchange]:
    """Parse a Burp XML export defensively into ImportedExchange records."""
    raise NotImplementedError("parse_burp_xml is not implemented yet.")
