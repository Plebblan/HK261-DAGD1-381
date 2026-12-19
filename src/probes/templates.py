"""Deterministic template-mutation probe generation for F1-F5."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class ProbeCase:
    """Single authorization or business-logic probe generated from the frozen model."""

    probe_id: str
    family: str                                      # F1-F5
    operation_id: str
    actor: str                                       # inventory actor that sends the probe
    method: str
    path: str
    headers: dict[str, str] = field(default_factory=dict)
    body: Any = None
    target_object_id: str | None = None              # object the probe tries to reach
    metadata: dict[str, Any] = field(default_factory=dict)


def generate_probes(
    *,
    model: Any,
    families: tuple[str, ...] = ("F1", "F2", "F3", "F4", "F5"),
) -> list[ProbeCase]:
    """Generate deterministic F1-F5 probes from the frozen model.

    Baselines: F2 is preceded by a permitted actor's request (a cell
    ``allow``); with no permitted actor the attack is still sent and the
    verdict is fixed to ``needs_review`` / ``no_observable``. F3-R and F5 have
    no baseline: ``valid_request`` (c) means the sequence prefix succeeded.
    """
    """Enumerate F1/F2 hypotheses deterministically from a frozen model.

    This is deliberately an intent enumerator, not a request sender. Traffic
    planning remains in ``stage_probe`` so every request passes the session
    manager and its send-policy check.
    """
    data = model if isinstance(model, dict) else vars(model)
    policy = data.get("access_policy") or {}
    actors = data.get("actors") or {}
    resources = data.get("resources") or {}
    operations = resources.get("operations") or {}
    bindings = policy.get("object_bindings") or {}
    permissions = policy.get("operation_permissions") or {}
    wanted = set(families)
    cases: list[ProbeCase] = []
    for operation_id, op in sorted(operations.items()):
        resource = op.get("type")
        if not resource:
            continue
        binding = bindings.get(resource) or {}
        contexts: dict[str, list[str]] = {}
        for actor, info in sorted(actors.items()):
            contexts.setdefault(info.get("context") or f"label:{actor}", []).append(actor)
        if "F1" in wanted and (binding.get("user") or {}).get("value") is True:
            for owner in sorted(a for a in actors if a != "anonymous"):
                for test_actor in sorted(a for a in actors if a not in ("anonymous", owner)):
                    owner_info, test_info = actors[owner], actors[test_actor]
                    if owner_info.get("tenant") != test_info.get("tenant"):
                        continue
                    test_context = test_info.get("context") or f"label:{test_actor}"
                    cell = (permissions.get(test_context) or {}).get(operation_id) or {}
                    if cell.get("value") == "deny":
                        continue
                    cases.append(ProbeCase(f"F1:{operation_id}:{owner}:{test_actor}", "F1", operation_id,
                                           test_actor, op.get("method", "GET"), op.get("route_template", ""),
                                           metadata={"template": "F1.non_owner_same_tenant", "resource": resource,
                                                     "owner_actor": owner, "test_actor": test_actor}))
        if "F2" in wanted:
            for context, row in sorted(permissions.items()):
                cell = row.get(operation_id) or {}
                if cell.get("value") != "deny":
                    continue
                for actor, info in sorted(actors.items()):
                    if actor == "anonymous":
                        actor_context = "anonymous"
                    else:
                        actor_context = info.get("context") or f"label:{actor}"
                    if actor_context == context:
                        cases.append(ProbeCase(f"F2:{operation_id}:{actor}", "F2", operation_id, actor,
                                               op.get("method", "GET"), op.get("route_template", ""),
                                               metadata={"template": "F2.deny_cell", "resource": resource,
                                                         "test_actor": actor, "context": context}))
    return sorted(cases, key=lambda c: (c.family, c.operation_id, c.actor, c.probe_id))
