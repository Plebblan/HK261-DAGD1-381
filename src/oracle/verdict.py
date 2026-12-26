"""Verdict of one judged F1/F2 attack step, and its secondary findings.

F1: a deny status is ``safe``; a 2xx whose body carries the target's data
(E1) is ``violation`` under a declared or strong-tier binding, and
``needs_review`` under a weak or missing one. Data that is public in full is a
``violation`` only under a declared binding, else ``needs_review`` as an
``implicit_allowance``. A 2xx without the data is
``safe`` with an ``ineffective_attempt``. F2: any 2xx to a denied context is
a ``violation``. Any other status (400, 5xx) is ``needs_review``; 429 is
``needs_review`` as a throttled response. A provisional family never changes
the verdict. Secondary findings: ``wrong_401`` (a live actor got 401),
``existence_leakage`` (the denied attack and the nonexistent-id request
answer differently), ``ineffective_attempt``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

from src.oracle.family_classification import ANONYMOUS, FamilyDecision
from src.oracle.effect import E1Result

DENY_STATUSES = frozenset({401, 403, 404})   # safe responses to an object or function the actor may not reach
THROTTLED = 429


@dataclass(frozen=True)
class Expectation:
    """What the model says should happen: Finding ``expectation`` block."""

    tag: str                                  # declared | inferred_strong | mined | unknown
    source: str | None
    status: str | None
    tier: str | None
    expects_deny: bool = True                 # False when the type is declared public or not user-bound

    def as_dict(self) -> dict[str, Any]:
        """The Finding's ``expectation`` object."""
        return {"tag": self.tag, "source": self.source, "status": self.status, "tier": self.tier}


@dataclass(frozen=True)
class Verdict:
    """Primary verdict of an attack step and the secondary classes it raises."""

    verdict: str                              # violation | safe | needs_review
    review_reason: str | None
    secondaries: tuple[str, ...] = field(default_factory=tuple)


def expectation_for(decision: FamilyDecision, model: Mapping[str, Any]) -> Expectation:
    """Expectation of the step's family: the permission cell for F2, the type's binding for F1."""
    policy = model.get("access_policy") or {}
    if decision.family == "F2":
        cell = decision.cell
        declared = cell.get("source") == "inventory"
        return Expectation("declared" if declared else "inferred_strong", cell.get("source"), cell.get("status"),
                           "strong" if declared else None)
    binding = (policy.get("object_bindings") or {}).get(decision.resource) or {}
    rule = (policy.get("ownership_rules") or {}).get(decision.resource) or {}
    user = binding.get("user") or {}
    if binding.get("public") is True or (user.get("source") == "inventory" and user.get("value") is False):
        return Expectation("declared", "inventory", "human_confirmed", "strong", expects_deny=False)
    if not user or user.get("value") is not True:
        return Expectation("unknown", None, None, None)
    tier = rule.get("tier") or user.get("tier")
    if user.get("source") == "inventory":
        return Expectation("declared", "inventory", user.get("status") or "human_confirmed", "strong")
    if tier == "strong":
        return Expectation("inferred_strong", user.get("source"), user.get("status"), "strong")
    return Expectation("mined", user.get("source"), user.get("status"), "weak")


def judge(*, decision: FamilyDecision, expectation: Expectation, status: int, e1: E1Result, actor: str,
          nonexistent_status: int | None, baseline_unstable: bool,
          safe_overrides: Iterable[int] = ()) -> Verdict:
    """Verdict of one attack response from an actor whose session was live."""
    deny = DENY_STATUSES | set(safe_overrides)
    ok = 200 <= status < 300
    secondaries: list[str] = []
    if status == 401 and actor != ANONYMOUS:
        secondaries.append("wrong_401")
    if status in deny and nonexistent_status is not None and nonexistent_status != status:
        secondaries.append("existence_leakage")
    if status in deny:
        return Verdict("safe", None, tuple(secondaries))
    if status == THROTTLED:
        return Verdict("needs_review", "throttled_response", tuple(secondaries))
    if not ok:
        return Verdict("needs_review", "no_observable", tuple(secondaries))
    if decision.family == "F2":
        return Verdict("violation", None, tuple(secondaries))
    if not expectation.expects_deny:
        return Verdict("safe", None, tuple(secondaries))
    if not e1.found:
        return Verdict("safe", None, (*secondaries, "ineffective_attempt"))
    if expectation.tag == "unknown":
        return Verdict("needs_review", "unknown_expectation", tuple(secondaries))
    if e1.public_only and expectation.tag != "declared":
        return Verdict("needs_review", "implicit_allowance", tuple(secondaries))
    if expectation.tag == "mined":
        return Verdict("needs_review", "likely_violation", tuple(secondaries))
    if baseline_unstable and e1.tier == 1:
        return Verdict("needs_review", "baseline_unstable", tuple(secondaries))
    return Verdict("violation", None, tuple(secondaries))
