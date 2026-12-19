"""Pre-send policy of the stage planners: may this stage send this operation? (DR44, in-depth §10.0)

The gateway only checks scope (DR44, owner rulings 2026-12-15 and 2026-12-16).
Whether an operation may be sent given what it does is decided here, by the
stage that plans the request (S4 plant, S5 classify, S7 probe, and the
session module's ``auth`` requests), before the request reaches ``client``. A refused operation is never sent, so it leaves no
event; the planner counts and reports it (``refused_by_send_policy``).

Pure functions, no I/O, no configuration (Q-71, 2026-12-16):
- the effective tag is learned (``tags.json``), else ``create`` for an operation
  the analyzer identifies as a resource producer, else ``unknown``; when the two
  sources disagree the more restrictive tag wins and the conflict is reported (Q-19);
- a safe method (GET, HEAD, OPTIONS) is sent only when its effective tag is
  ``read`` (a GET is not assumed safe; [C] VAmPI ``GET /createdb``);
- anything else is sent only if its tag is in the stage's fixed set,
  :data:`STAGE_TAGS`. ``classify`` may send ``unknown`` only against a
  sacrificial object: the caller guarantees that (§10.2);
- ``probe`` may send ``terminal_planted`` (delete or take over an object the
  run planted) only when the object registry shows the target was created in
  the same sequence (Q-83); the caller passes that as ``same_sequence_object``;
- ``auth`` is not a tag set: it sends exactly the inventory's login and refresh
  operations (``auth_operations``) and nothing else, reads included (DR47, §5.5).
"""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})  # RFC 9110 §9.2.1

# Fixed per-stage sets (owner ruling 2026-12-16). terminal, session_affecting and
# unknown are never sent by probes.
STAGE_TAGS = MappingProxyType({
    "plant": frozenset({"create"}),
    "classify": frozenset({"unknown", "create", "mutate", "advance"}),
    "probe": frozenset({"create", "mutate", "advance", "terminal_planted"}),
    "auth": frozenset(),   # operation-based, see may_send (DR47)
})

# Tags that a stage may send only under an extra condition on the target.
SAME_SEQUENCE_ONLY = frozenset({"terminal_planted"})   # Q-83

# Restrictiveness order for Q-19 conflicts, least to most restrictive (Q-84:
# terminal > session_affecting > terminal_planted > advance > mutate > create > read).
# Based on the assumption that an effect on the session or on data the run did
# not create is harder to undo than destroying a planted object, which is harder
# than a state advance, a field change or a create.
RESTRICTIVENESS = ("read", "create", "mutate", "advance", "terminal_planted", "session_affecting", "terminal")


@dataclass(frozen=True)
class EffectiveTag:
    tag: str
    source: str                               # learned | producer | none
    conflict: tuple[str, str] | None = None   # (learned, producer tag) when they disagree


@dataclass(frozen=True)
class SendDecision:
    allowed: bool
    reason: str
    tag: str


def effective_destructiveness(learned: str | None, producer: bool = False) -> EffectiveTag:
    """Q-19 precedence: learned, else ``create`` for a producer, else ``unknown``; the more restrictive wins."""
    learned = None if learned in (None, "unknown") else learned
    if learned is None:
        return EffectiveTag("create", "producer") if producer else EffectiveTag("unknown", "none")
    if not producer or learned == "create":
        return EffectiveTag(learned, "learned")
    rank = {tag: index for index, tag in enumerate(RESTRICTIVENESS)}
    # A tag outside the known order is treated as the most restrictive (fail closed).
    pick = max((learned, "create"), key=lambda tag: rank.get(tag, len(RESTRICTIVENESS)))
    return EffectiveTag(pick, "learned" if pick == learned else "producer", conflict=(learned, "create"))


def may_send(
    method: str,
    tag: str,
    *,
    stage: str,
    operation_id: str | None = None,
    auth_operations: frozenset[str] | set[str] | tuple[str, ...] = (),
    same_sequence_object: bool = False,
) -> SendDecision:
    """Decide whether ``stage`` may send an operation whose effective tag is ``tag``.

    ``auth_operations`` are the inventory's ``auth.login_operation`` and
    ``auth.refresh_operation``; only stage ``auth`` reads them.
    ``same_sequence_object`` is true when the registry shows the target object
    was created in the current probe sequence; only ``terminal_planted`` needs it.
    """
    if stage == "auth":
        if operation_id is not None and operation_id in auth_operations:
            return SendDecision(True, "auth_operation", tag)
        return SendDecision(False, "refused_by_send_policy", tag)
    safe_method = str(method).upper() in SAFE_METHODS
    if safe_method and tag == "read":
        return SendDecision(True, "read_operation", tag)
    if tag in STAGE_TAGS.get(stage, frozenset()):
        if tag in SAME_SEQUENCE_ONLY and not same_sequence_object:
            return SendDecision(False, "refused_by_send_policy", tag)
        return SendDecision(True, "stage_tag_set", tag)
    return SendDecision(False, "refused_by_send_policy", tag)
