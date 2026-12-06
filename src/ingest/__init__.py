"""Traffic ingestion adapters (HAR, Burp XML) and shared import pipeline."""

from __future__ import annotations

from src.ingest.base import (
    ImportedExchange,
    IngestError,
    IngestReport,
    detect_format,
    ingest_file,
)
from src.ingest.burp_xml import parse_burp_xml
from src.ingest.har import parse_har

__all__ = [
    "ImportedExchange",
    "IngestError",
    "IngestReport",
    "detect_format",
    "ingest_file",
    "parse_burp_xml",
    "parse_har",
]
