"""Family of a judged attack step from the frozen model: rule D7 (families.yaml), F1 slice.

A ``deny`` permission cell makes the step F2. A cross-tenant object access
on a tenant-bound type with both tenants known is F4, which this build does
not judge yet (``f4_deferred``). Everything else is F1: ``provisional`` when
the cell is unknown, ``tenant_unknown`` when either tenant is unknown.
``anonymous`` is never F4.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

ANONYMOUS = "anonymous"


@dataclass(frozen=True)
class FamilyDecision:
    """Family of one attack step, or why it is left unjudged."""

    family: str | None                         # F1 | F2, None when deferred
    provisional: bool                          # permission cell unknown
    tenant_unknown: bool                       # actor's or object's tenant unknown
    cell: Mapping[str, Any]                    # operation_permissions cell used
    context: str                               # actor context key of the test actor
    resource: str | None                       # type of the target object
    object_id: str | None                      # target object, from the registry
    actor_tenant: str | None
    object_tenant: str | None
    deferred: str | None = None                # reason the step is not judged


def _attr(obj: Any, name: str, default: Any = None) -> Any:
    """Attribute or mapping key of ``obj``."""
    if isinstance(obj, Mapping):
        return obj.get(name, default)
    return getattr(obj, name, default)


def target_object(attack: Any, registry: Mapping[str, Mapping[str, Any]]) -> Mapping[str, Any] | None:
    """Registry entry of the object an attack step targets: its ``object_id``, else an id in its path."""
    object_id = _attr(attack, "object_id")
    if object_id is not None and str(object_id) in registry:
        return registry[str(object_id)]
    segments = str(_attr(attack, "path", "") or "").split("?")[0].split("/")
    for segment in reversed(segments):
        if segment in registry:
            return registry[segment]
    return None


def classify(context: Any, model: Mapping[str, Any]) -> FamilyDecision:
    """Family of the context's attack step under the model."""
    attack = _attr(context, "attack")
    actor = str(_attr(attack, "actor"))
    operation_id = str(_attr(attack, "operation_id"))
    actors = model.get("actors") or {}
    actor_info = actors.get(actor) or {}
    actor_context = ANONYMOUS if actor == ANONYMOUS else str(actor_info.get("context") or f"label:{actor}")
    policy = model.get("access_policy") or {}
    cell = ((policy.get("operation_permissions") or {}).get(actor_context) or {}).get(operation_id) or {"value": "unknown"}
    entry = target_object(attack, _attr(context, "registry") or {})
    resource = entry.get("resource") if entry else None
    binding = ((policy.get("object_bindings") or {}).get(resource) or {}) if resource else {}
    actor_tenant = actor_info.get("tenant") if actor != ANONYMOUS else None
    object_tenant = entry.get("tenant") if entry else None
    tenant_unknown = actor != ANONYMOUS and (actor_tenant is None or object_tenant is None)
    common = dict(cell=cell, context=actor_context, resource=resource,
                  object_id=str(entry["object_id"]) if entry and entry.get("object_id") is not None else None,
                  actor_tenant=actor_tenant, object_tenant=object_tenant)
    if cell.get("value") == "deny":
        return FamilyDecision("F2", False, tenant_unknown, **common)
    tenant_bound = (binding.get("tenant") or {}).get("value") is True
    if actor != ANONYMOUS and tenant_bound and not tenant_unknown and actor_tenant != object_tenant:
        return FamilyDecision(None, False, False, deferred="f4_deferred", **common)
    return FamilyDecision("F1", cell.get("value") != "allow", tenant_unknown, **common)
