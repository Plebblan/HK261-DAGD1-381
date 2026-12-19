"""Actor sessions and the send path shared by the traffic stages."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from src.session.manager import ANONYMOUS, Credential, SendResult, SessionManager, json_path, leaves


def session_for(ctx: Any) -> SessionManager:
    """The run's session manager, built on first use; its tags are reloaded on every call.

    Needs ``ctx.client``; the identity-read candidates come from ``resources.json``.
    """
    from src.inference.tags import TagBook
    from src.inventory.loader import load_inventory
    from src.spec.loader import load_spec

    if ctx.client is None:
        raise RuntimeError("traffic stages need ctx.client")
    tagbook = TagBook.load(Path(ctx.run_dir), ctx.config)
    if ctx.session is None:
        resources_path = Path(ctx.run_dir) / "artifacts" / "resources.json"
        resources = json.loads(resources_path.read_text(encoding="utf-8")) if resources_path.is_file() else {}
        ctx.session = SessionManager(
            inventory=load_inventory(Path(ctx.inputs["inventory"])),
            spec=load_spec(ctx.inputs["openapi"]),
            client=ctx.client, run_id=ctx.run_id, tagbook=tagbook,
            identity_reads=resources.get("identity_reads") or (), config=ctx.config,
        )
    ctx.session.tagbook = tagbook
    return ctx.session


__all__ = ["ANONYMOUS", "Credential", "SendResult", "SessionManager", "json_path", "leaves", "session_for"]
