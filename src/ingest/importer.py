"""Public entry point: import one capture file into the evidence store."""
from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Iterable

from src.common.logging import log_context
from src.inventory import Inventory
from src.store.store import Store

from .har import (
    DEFAULT_MAX_BODY_BYTES,
    DEFAULT_MAX_ENTRIES,
    DEFAULT_MAX_FILE_BYTES,
    parse_har_file,
)
from .stage import ingest_exchanges

logger = logging.getLogger(__name__)


def import_har(
    path: str | Path,
    store: Store,
    *,
    run_id: str,
    inventory: Inventory,
    operations: Iterable[Any] | None = None,
    actor: str | None = None,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_entries: int = DEFAULT_MAX_ENTRIES,
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
) -> dict[str, Any]:
    """Import a JSON or XML HAR as historical traffic (origin ``import``).

    ``inventory`` attributes each request to an actor from its credentials
    and scopes out third-party hosts. ``operations`` (``NormalizedSpec.operations``)
    enables operation matching; without it ``operation_id`` stays null.
    ``actor`` is the per-file fallback for requests whose credential the
    inventory cannot attribute. Files carrying lab-only labels are rejected.
    """
    if not run_id:
        raise ValueError("run_id is required when importing HAR")
    source = Path(path)
    try:
        exchanges, source_format, source_hash = parse_har_file(
            source,
            max_file_bytes=max_file_bytes,
            max_entries=max_entries,
            max_body_bytes=max_body_bytes,
        )
        return ingest_exchanges(
            exchanges,
            store,
            inventory=inventory,
            run_id=run_id,
            source_hash=source_hash,
            source_file=str(source.resolve()),
            source_format=source_format,
            operations=operations,
            fallback_actor=actor,
        )
    except Exception:
        with log_context(run_id=run_id):
            logger.exception("ingest action_failure: could not import HAR")
        raise
