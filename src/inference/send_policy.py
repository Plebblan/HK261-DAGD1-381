"""Pre-send policy of the stage planners: may this stage send this operation? (DR44)

The gateway checks scope and the allowlist only (DR44, owner ruling 2026-12-15).
Whether an operation may be sent given what it does is decided here, by the
stage that plans the request (S4 plant, S5 classify/infer, S7 probe), before
the request reaches ``client``. A refused operation is never sent, so it
leaves no event; the planner reports it (``skipped_by_config``).

Pure functions, no I/O. Rules moved unchanged from the gateway engine:
- a safe method (GET, HEAD, OPTIONS) is sent without approval only when its
  effective tag is ``read`` (a GET is not assumed safe; [C] VAmPI ``GET /createdb``);
- anything else needs its effective tag in the stage's ``approval_scopes``
  entry (DR10: approval comes from run configuration, per stage);
- the effective tag follows Q-19: declared in ``gateway.yaml``, else learned
  in ``tags.json``, else ``unknown``; on a conflict the more restrictive tag
  wins and the conflict is reported.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})  # RFC 9110 §9.2.1

# Restrictiveness order for Q-19 conflicts, least to most restrictive. Based on
# the assumption that an effect on the session or a terminal state is harder to
# undo than a state advance, which is harder than a field change or a create.
RESTRICTIVENESS = ("read", "create", "mutate", "advance", "session_affecting", "terminal")


@dataclass(frozen=True)
class EffectiveTag:
    tag: str
    source: str                  # declared | learned | none
    conflict: tuple[str, str] | None = None  # (declared, learned) when they disagree


@dataclass(frozen=True)
class SendDecision:
    allowed: bool
    reason: str
    tag: str


def effective_destructiveness(declared: str | None, learned: str | None) -> EffectiveTag:
    """Q-19 precedence: declared, then learned, then ``unknown``; the more restrictive wins."""
    declared = None if declared in (None, "unknown") else declared
    learned = None if learned in (None, "unknown") else learned
    if declared is None and learned is None:
        return EffectiveTag("unknown", "none")
    if learned is None:
        return EffectiveTag(declared, "declared")  # type: ignore[arg-type]
    if declared is None:
        return EffectiveTag(learned, "learned")
    if declared == learned:
        return EffectiveTag(declared, "declared")
    rank = {tag: index for index, tag in enumerate(RESTRICTIVENESS)}
    # A tag outside the known order is treated as the most restrictive (fail closed).
    pick = max((declared, learned), key=lambda tag: rank.get(tag, len(RESTRICTIVENESS)))
    return EffectiveTag(pick, "declared" if pick == declared else "learned", conflict=(declared, learned))


def may_send(method: str, tag: str, *, stage: str, approval_scopes: Mapping[str, Any] | None) -> SendDecision:
    """Decide whether ``stage`` may send an operation with effective ``tag``."""
    safe_method = str(method).upper() in SAFE_METHODS
    if safe_method and tag == "read":
        return SendDecision(True, "read_operation", tag)
    scope = (approval_scopes or {}).get(stage) if isinstance(approval_scopes, Mapping) else None
    if isinstance(scope, (list, tuple, set, frozenset)) and tag in scope:
        return SendDecision(True, "stage_scope", tag)
    # A safe method is refused only because its effect is not known to be a read.
    return SendDecision(False, "approval_required" if safe_method else "write_requires_approval", tag)
