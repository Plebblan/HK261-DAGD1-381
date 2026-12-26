"""Builders of the frozen model's sections, one pure function per section; no I/O.

Every element carries ``value``, ``source``, ``status``, ``support`` and
``evidence``. Inventory values beat inferred ones; a disagreement keeps the
inventory value and is listed in ``conflicts``.
"""

from __future__ import annotations

import fnmatch
import re
from typing import Any, Iterable, Mapping

ANONYMOUS = "anonymous"
# Field names never counted as public, even when a public list returns them.
SENSITIVE_PATTERN = re.compile(r"(?i)(password|passwd|secret|token|hash|ssn|card|internal|api_?key|credential)")
MIN_OBJECTS = 2                # planted objects a type-level rule needs
MIN_SESSIONS = 2               # sessions a type-level rule needs


def context_key(role: str | None, tenant: str | None, label: str) -> str:
    """Key of an actor context: ``role|tenant``, or the label when no role is known."""
    if label == ANONYMOUS:
        return ANONYMOUS
    if role is None:
        return f"label:{label}"
    return f"{role}|{tenant or '-'}"


def element(value: Any, source: str | None, status: str | None, *, support: Mapping[str, int] | None = None,
            evidence: Iterable[str] = (), **extra: Any) -> dict[str, Any]:
    """One model element with its provenance."""
    return {"value": value, "source": source, "status": status,
            "support": dict(support or {"objects": 0, "sessions": 0, "actors": 0}),
            "evidence": sorted({e for e in evidence if e}), **extra}


def build_actors(inventory: Any) -> dict[str, Any]:
    """Actors with their role, tenant and context; never a secret."""
    actors = {}
    for label in sorted(inventory.actors):
        actor = inventory.actors[label]
        actors[label] = {
            "role": actor.role, "tenant": actor.tenant,
            "context": context_key(actor.role, actor.tenant, label),
            "context_fallback": actor.role is None and label != ANONYMOUS,
            "sessions": [s.session_id for s in actor.sessions], "source": "inventory",
        }
    return actors


def build_resources(resources: Mapping[str, Any], feedback: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """The analyzer's resource map with the runtime confirmations of each type's list read."""
    types = {name: dict(entry) for name, entry in (resources.get("types") or {}).items()}
    for fact in feedback:
        entry = types.get(fact.get("resource"))
        if entry is not None and fact.get("fact") == "snapshot_pair_confirmed":
            entry["snapshot_pair_confirmed"] = True
    return {"types": dict(sorted(types.items())), "operations": resources.get("operations") or {},
            "identity_reads": resources.get("identity_reads") or [], "unmapped": resources.get("unmapped") or []}


def _role_matches(rule: Any, actor: Mapping[str, Any]) -> bool:
    """True when an inventory role rule covers the actor's role and tenant."""
    return rule.role == actor["role"] and (rule.tenants is None or actor["tenant"] in rule.tenants)


def _op_in_rule(rule: Any, operation_id: str, record: Mapping[str, Any]) -> bool:
    """True when an inventory role rule lists the operation by id or path glob."""
    if operation_id in rule.operations:
        return True
    keys = (record.get("route_template", ""), f"{record.get('method')} {record.get('route_template')}")
    return any(fnmatch.fnmatchcase(key, pattern) for pattern in rule.paths for key in keys)


def build_permissions(actors: Mapping[str, Any], operations: Mapping[str, Mapping[str, Any]], business_rules: Any,
                      successes: Iterable[Mapping[str, Any]]) -> dict[str, dict[str, Any]]:
    """(actor context, operation) -> allow | deny | unknown.

    Inventory role rules first (deny for unlisted only when exhaustive), then
    OpenAPI security for ``anonymous``, then allow-only cells inferred from
    build-phase 2xx responses seen from at least two sessions of the context.
    """
    rules = list(getattr(business_rules, "role_operations", ()) or ())
    contexts = sorted({a["context"] for a in actors.values()})
    seen: dict[tuple[str, str], set[tuple[str, str]]] = {}
    evidence: dict[tuple[str, str], list[str]] = {}
    for event in successes:
        actor = actors.get(event.get("actor"))
        if actor is None or event.get("operation_id") not in operations:
            continue
        key = (actor["context"], event["operation_id"])
        seen.setdefault(key, set()).add((event["actor"], str(event.get("session_id"))))
        evidence.setdefault(key, []).append(event["event_id"])
    cells: dict[str, dict[str, Any]] = {}
    for context in contexts:
        members = [a for a in actors.values() if a["context"] == context]
        row: dict[str, Any] = {}
        for operation_id in sorted(operations):
            record = operations[operation_id]
            cell = None
            for rule in rules:
                if members and all(_role_matches(rule, m) for m in members):
                    if _op_in_rule(rule, operation_id, record):
                        cell = element("allow", "inventory", "human_confirmed")
                        break
                    if rule.exhaustive:
                        cell = element("deny", "inventory", "human_confirmed")
            if cell is None and context == ANONYMOUS:
                cell = element("deny" if record.get("secured") else "allow", "openapi", None)
            if cell is None:
                sessions = seen.get((context, operation_id), set())
                if len(sessions) >= MIN_SESSIONS:
                    cell = element("allow", "inferred_runtime", "inferred",
                                   support={"objects": 0, "sessions": len(sessions), "actors": len({a for a, _ in sessions})},
                                   evidence=evidence[(context, operation_id)])
            row[operation_id] = cell or element("unknown", None, None)
        cells[context] = row
    return cells


def _same_tenant(a: str | None, b: str | None) -> bool:
    """True unless both tenants are known and differ."""
    return a is None or b is None or a == b


def _owner_rule(objects: list[Mapping[str, Any]]) -> tuple[str | None, str | None]:
    """(owner field, how it was found) when every planted object shows the owner the same way."""
    fields = {o.get("owner_field") for o in objects}
    if len(fields) == 1 and None not in fields:
        return fields.pop(), "identifier_match"
    creators = sorted({o["creator_actor"] for o in objects})
    if len(creators) < 2:
        return None, None
    keys = set.intersection(*(set(o.get("leaf_hashes") or {}) for o in objects)) if objects else set()
    for key in sorted(keys):
        per_creator = {}
        constant = True
        for o in objects:
            value = o["leaf_hashes"][key]
            if per_creator.setdefault(o["creator_actor"], value) != value:
                constant = False
                break
        if constant and len(set(per_creator.values())) == len(creators):
            return key, "constant_per_creator"
    return None, None


def _scoped_list(objects: list[Mapping[str, Any]], projections: list[Mapping[str, Any]]) -> bool:
    """True when each object's list hides it from at least two same-tenant sessions that do see their own objects."""
    for obj in objects:
        hidden = {(p["viewer_actor"], p["viewer_session"]) for p in projections
                  if p["object_id"] == obj["object_id"] and p["viewer_actor"] not in (obj["creator_actor"], ANONYMOUS)
                  and _same_tenant(p.get("viewer_tenant"), obj.get("creator_tenant"))
                  and not p["found"] and p["own_planted_visible"] and p.get("status") is not None and 200 <= p["status"] < 300}
        if len(hidden) < MIN_SESSIONS:
            return False
    return True


def _tenant_flag(objects: list[Mapping[str, Any]]) -> dict[str, Any]:
    """Whether a type is tenant-bound: only when its instances are created into a tenant.

    Not bound: a creator without a tenant produced an instance that carries
    none. Bound: every instance carries a tenant equal to its creator's.
    Otherwise unknown.
    """
    evidence = [o["producing_event_id"] for o in objects]
    sessions = len({(o["creator_actor"], o["creator_session"]) for o in objects})
    support = {"objects": len(objects), "sessions": sessions, "actors": len({o["creator_actor"] for o in objects})}
    if any(o.get("instance_tenant") is None and o.get("creator_tenant") is None for o in objects):
        return element(False, "inferred_runtime", "inferred", support=support, evidence=evidence, rule="tenantless_instance")
    if (len(objects) >= MIN_OBJECTS and sessions >= MIN_SESSIONS
            and all(o.get("instance_tenant") is not None and o.get("instance_tenant") == o.get("creator_tenant") for o in objects)):
        rule = "tenant_path_param" if all(o.get("tenant_path_param") for o in objects) else "instance_tenant_matches_creator"
        return element(True, "inferred_runtime", "inferred", support=support, evidence=evidence, rule=rule)
    return element("unknown", None, None, support=support, evidence=evidence)


def build_bindings(planted: list[Mapping[str, Any]], projections: list[Mapping[str, Any]], business_rules: Any,
                   actors: Mapping[str, Any]) -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]]]:
    """(object_bindings, ownership_rules, conflicts) per planted or declared type.

    Strong tier: one owner field identifies the creator on every planted
    object, or the type's list hides each object from at least two other
    same-tenant sessions that do see their own objects. Weak otherwise, with
    the contexts that saw the object in ``visible_to``. The public projection
    of each list read is the keys that anonymous or other same-tenant viewers
    saw, minus sensitive-looking names.
    """
    bindings: dict[str, Any] = {}
    rules: dict[str, Any] = {}
    conflicts: list[dict[str, Any]] = []
    by_type: dict[str, list[Mapping[str, Any]]] = {}
    for obs in planted:
        by_type.setdefault(obs["resource"], []).append(obs)
    for resource in sorted(by_type):
        objects = by_type[resource]
        views = [p for p in projections if p["resource"] == resource]
        sessions = len({(o["creator_actor"], o["creator_session"]) for o in objects})
        support = {"objects": len(objects), "sessions": sessions, "actors": len({o["creator_actor"] for o in objects})}
        evidence = [o["producing_event_id"] for o in objects]
        field, how = _owner_rule(objects)
        enough = len(objects) >= MIN_OBJECTS and sessions >= MIN_SESSIONS
        if how == "identifier_match" and enough:
            tier, rule = "strong", how
        elif enough and views and _scoped_list(objects, views):
            tier, rule = "strong", "scoped_list"
        else:
            tier, rule = "weak", how or "observed"
        visible_to = sorted({actors[p["viewer_actor"]]["context"] for p in views
                             if p["found"] and p["viewer_actor"] in actors and p["viewer_actor"] not in {o["creator_actor"] for o in objects if o["object_id"] == p["object_id"]}})
        projection: dict[str, list[str]] = {}
        for p in views:
            creator_tenant = p.get("creator_tenant")
            public_viewer = p["viewer_actor"] == ANONYMOUS or (p["viewer_actor"] != p["creator_actor"] and _same_tenant(p.get("viewer_tenant"), creator_tenant))
            if p["found"] and public_viewer:
                keys = projection.setdefault(p["list_op"], [])
                keys.extend(k for k in p["keys"] if not SENSITIVE_PATTERN.search(k) and k not in keys)
        bindings[resource] = {
            "user": element(True, "inferred_runtime", "inferred", support=support, evidence=evidence, tier=tier, rule=rule),
            "tenant": _tenant_flag(objects),
            "public_projection": {op: sorted(keys) for op, keys in sorted(projection.items())},
        }
        tenant_fields = {o.get("tenant_field") for o in objects} - {None}
        tenant_params = {o.get("tenant_path_param") for o in objects} - {None}
        rules[resource] = element(
            {"owner_field": field, "tenant_field": sorted(tenant_fields)[0] if len(tenant_fields) == 1 else None,
             "tenant_path_param": sorted(tenant_params)[0] if len(tenant_params) == 1 else None},
            "inferred_runtime", "inferred", support=support, evidence=evidence,
            tier=tier, rule=rule, visible_to=visible_to if tier == "weak" else [],
        )
    for declared in getattr(business_rules, "object_bindings", ()) or ():
        entry = bindings.setdefault(declared.resource, {"public_projection": {}})
        inferred = entry.get("user")
        user = element(declared.bound_to == "user", "inventory", "human_confirmed", tier="strong", rule="declared")
        tenant = element(declared.bound_to == "tenant", "inventory", "human_confirmed", rule="declared")
        if declared.bound_to == "user":
            tenant = entry.get("tenant") or element("unknown", None, None)
        if inferred is not None and inferred["value"] != user["value"]:
            conflicts.append({"section": "object_bindings", "resource": declared.resource, "field": "user",
                              "declared": user["value"], "inferred": inferred["value"], "used": "declared"})
        if entry.get("tenant") is not None and entry["tenant"]["value"] not in ("unknown", tenant["value"]):
            conflicts.append({"section": "object_bindings", "resource": declared.resource, "field": "tenant",
                              "declared": tenant["value"], "inferred": entry["tenant"]["value"], "used": "declared"})
        entry["user"] = user
        entry["tenant"] = tenant
        entry["public"] = declared.bound_to == "public"
        rule_value = dict((rules.get(declared.resource) or {}).get("value") or {})
        rule_value["owner_field"] = declared.owner_field or rule_value.get("owner_field")
        rule_value["tenant_field"] = declared.tenant_field or rule_value.get("tenant_field")
        rules[declared.resource] = element(rule_value, "inventory", "human_confirmed", tier="strong", rule="declared", visible_to=[])
    return dict(sorted(bindings.items())), dict(sorted(rules.items())), conflicts


def review_entries(bindings: Mapping[str, Any], rules: Mapping[str, Any], permissions: Mapping[str, Any],
                   conflicts: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Review-queue entries for every inferred binding, projection, tier, allow cell and conflict."""
    entries: list[dict[str, Any]] = []

    def add(kind: str, key: str, element_name: str, evidence: Iterable[str], proposed: Any) -> None:
        """Append one entry with an id derived from its content."""
        entries.append({"entry_id": f"rq-model-{len(entries) + 1}", "kind": kind, "key": key, "element": element_name,
                        "evidence": sorted(set(evidence)), "proposed": proposed,
                        "decision": None, "decided_by": None, "decided_at": None})

    for resource, entry in bindings.items():
        for flag in ("user", "tenant"):
            item = entry.get(flag)
            if item and item["source"] not in ("inventory", None):
                add("binding", resource, f"object_bindings.{flag}", item["evidence"], {"value": item["value"], "tier": item.get("tier")})
        for list_op, keys in entry.get("public_projection", {}).items():
            add("projection", resource, f"public_projection.{list_op}", [], keys)
    for resource, rule in rules.items():
        if rule["source"] != "inventory":
            add("ownership_tier", resource, "ownership_rules", rule["evidence"], {"tier": rule["tier"], **rule["value"]})
    for context, row in permissions.items():
        for operation_id, cell in row.items():
            if cell["source"] == "inferred_runtime":
                add("permission", operation_id, f"operation_permissions.{context}", cell["evidence"], cell["value"])
    for conflict in conflicts:
        add("conflict", str(conflict.get("resource")), str(conflict.get("section")), [], dict(conflict))
    return entries
