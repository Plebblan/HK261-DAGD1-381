"""Pre-send policy of the stage planners: may this stage send this operation?

The gateway only checks scope.
Whether an operation may be sent given what it does is decided here, by the
stage that plans the request (S4 plant, S5 classify, S7 probe, and the
session module's ``auth`` requests), before the request reaches ``client``. A refused operation is never sent, so it leaves no
event; the planner counts and reports it (``refused_by_send_policy``).

Pure functions, no I/O, no configuration:
- the effective tag is learned (``tags.json``), else ``create`` for an operation
  the analyzer identifies as a resource producer, else ``unknown``; when the two
  sources disagree the more restrictive tag wins and the conflict is reported;
- a safe method (GET, HEAD, OPTIONS) is sent only when its effective tag is
  ``read`` (a GET is not assumed safe: some APIs change state on GET);
- anything else is sent only if its tag is in the stage's fixed set,
  :data:`STAGE_TAGS`. ``classify`` may send ``unknown`` only against a
  sacrificial object: the caller guarantees that;
- ``probe`` may send ``terminal_planted`` (delete or take over an object the
  run planted) only when the object registry shows the target was created in
  the same sequence; the caller passes that as ``same_sequence_object``;
- ``auth`` is not a tag set: it sends exactly the inventory's login and refresh
  operations (``auth_operations``) and nothing else, reads included.
"""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})  # methods HTTP defines as safe

# Stage -> tags it may send. terminal, session_affecting and
# unknown are never sent by probes.
STAGE_TAGS = MappingProxyType({
    "plant": frozenset({"create"}),
    "classify": frozenset({"unknown", "create", "mutate", "advance"}),
    "probe": frozenset({"create", "mutate", "advance", "terminal_planted"}),
    "auth": frozenset(),   # operation-based, see may_send
})

# Tags that a stage may send only under an extra condition on the target.
SAME_SEQUENCE_ONLY = frozenset({"terminal_planted"})

# Tags from least to most restrictive, used to settle a learned/producer conflict.
# An effect on the session or on data the run did not create is harder to undo
# than destroying a planted object, which is harder than a state advance, a field
# change or a create.
RESTRICTIVENESS = ("read", "create", "mutate", "advance", "terminal_planted", "session_affecting", "terminal")


@dataclass(frozen=True)
class EffectiveTag:
    """The tag a stage plans with, and where it came from."""

    tag: str
    source: str                               # learned | producer | none
    conflict: tuple[str, str] | None = None   # (learned, producer tag) when they disagree


@dataclass(frozen=True)
class SendDecision:
    """Whether a stage may send an operation, and why."""

    allowed: bool
    reason: str                               # machine-readable reason code
    tag: str                                  # effective tag the decision used


def effective_destructiveness(learned: str | None, producer: bool = False) -> EffectiveTag:
    """Effective tag: learned, else ``create`` for a producer, else ``unknown``; the more restrictive wins."""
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

    ``auth_operations`` are the inventory's login operations (the auth block's
    and the actors' own) and ``auth.refresh_operation``; only stage ``auth`` reads them.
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
