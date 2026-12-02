"""Control-plane API for service health, findings review, and the kill switch."""

from __future__ import annotations

import logging
from typing import Any

from fastapi import FastAPI, HTTPException, Query
from pydantic import BaseModel, StrictBool

from src.common.logging import log_context
from src.gateway.kill_switch import KillSwitch
from src.store.store import Store

logger = logging.getLogger(__name__)


class KillSwitchUpdate(BaseModel):
    """Requested state for the shared gateway kill switch."""

    enabled: StrictBool

    class Config:
        extra = "forbid"


def create_app(*, store: Store, kill_switch: KillSwitch | None = None) -> FastAPI:
    """Build the API around the active store and gateway kill-switch instance.

    Pass the same ``kill_switch`` to the proxy adapter to make API changes take
    effect on new gateway requests. If omitted, a switch is created for this
    control API instance.
    """
    switch = kill_switch or KillSwitch()
    app = FastAPI(title="Gateway Control API", version="1.0.0")
    app.state.store = store
    app.state.kill_switch = switch

    @app.get("/health")
    def health() -> dict[str, str]:
        """Return a lightweight liveness response."""
        return {"status": "ok"}

    @app.get("/runs/{run_id}/findings")
    def findings(
        run_id: str,
        review_state: str | None = Query(default=None, max_length=64),
    ) -> dict[str, Any]:
        """List findings for a run, optionally filtered by review state."""
        with log_context(run_id=run_id):
            try:
                result = store.list_findings(run_id=run_id, review_state=review_state)
            except Exception:
                logger.exception("control action_failure: could not list findings")
                raise HTTPException(status_code=500, detail="could not load findings") from None
            logger.info("findings listed count=%d review_state=%s", len(result), review_state)
        return {"run_id": run_id, "findings": result}

    @app.get("/kill-switch")
    def get_kill_switch() -> dict[str, bool]:
        """Read the current emergency traffic-blocking state."""
        return {"enabled": switch.is_enabled()}

    @app.put("/kill-switch")
    def set_kill_switch(update: KillSwitchUpdate) -> dict[str, bool]:
        """Enable or disable emergency blocking for new gateway requests."""
        switch.set_enabled(update.enabled)
        logger.warning("control kill_switch changed enabled=%s", update.enabled)
        return {"enabled": switch.is_enabled()}

    return app


__all__ = ["KillSwitchUpdate", "create_app"]
