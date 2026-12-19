"""Inventory resources and optional business rules.

Parsed after the inventory has passed its JSON Schema, so shapes are trusted
here; this module checks names and, once the spec is known, resolves
operation references and expands ``paths`` globs (:func:`resolve_against_spec`).
Allow-only and open world: anything not listed is unknown, never deny.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Sequence

FieldSet = Mapping[str, Any]   # role -> "*" | tuple of field names


@dataclass(frozen=True)
class ResourceDecl:
    name: str
    id_params: tuple[str, ...]
    schemas: tuple[str, ...] = ()
    operations: tuple[str, ...] = ()


@dataclass(frozen=True)
class ObjectBinding:
    resource: str
    bound_to: str                      # user | tenant | public
    owner_field: str | None = None
    tenant_field: str | None = None


@dataclass(frozen=True)
class RoleOperations:
    role: str
    tenants: tuple[str, ...] | None = None    # None = every tenant
    exhaustive: bool = False
    operations: tuple[str, ...] = ()
    paths: tuple[str, ...] = ()


@dataclass(frozen=True)
class FieldPolicy:
    resource: str
    read: dict[str, Any] = field(default_factory=dict)
    write: dict[str, Any] = field(default_factory=dict)
    sensitive: tuple[str, ...] = ()
    exhaustive: bool = False


@dataclass(frozen=True)
class StateTransition:
    op: str
    from_states: tuple[str, ...]
    to: str


@dataclass(frozen=True)
class StateRule:
    resource: str
    state_field: str
    states: tuple[str, ...] = ()
    initial: tuple[str, ...] = ()
    final: tuple[str, ...] = ()
    transitions: tuple[StateTransition, ...] = ()
    single_use: tuple[str, ...] = ()
    exhaustive: bool = False


@dataclass(frozen=True)
class BusinessRules:
    object_bindings: tuple[ObjectBinding, ...] = ()
    role_operations: tuple[RoleOperations, ...] = ()
    field_policy: tuple[FieldPolicy, ...] = ()
    safe_status_overrides: dict[str, tuple[int, ...]] = field(default_factory=dict)
    state_rules: tuple[StateRule, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        """Canonical JSON-able form (for ``hints_hash`` and the redacted view)."""
        return {
            "object_bindings": [vars(b) for b in self.object_bindings],
            "role_operations": [
                {**vars(r), "tenants": list(r.tenants) if r.tenants else None,
                 "operations": list(r.operations), "paths": list(r.paths)}
                for r in self.role_operations
            ],
            "field_policy": [
                {"resource": p.resource, "read": _jsonable_fields(p.read), "write": _jsonable_fields(p.write),
                 "sensitive": list(p.sensitive), "exhaustive": p.exhaustive}
                for p in self.field_policy
            ],
            "safe_status_overrides": {op: list(codes) for op, codes in sorted(self.safe_status_overrides.items())},
            "state_rules": [
                {"resource": s.resource, "state_field": s.state_field, "states": list(s.states),
                 "initial": list(s.initial), "final": list(s.final),
                 "transitions": [{"op": t.op, "from": list(t.from_states), "to": t.to} for t in s.transitions],
                 "single_use": list(s.single_use), "exhaustive": s.exhaustive}
                for s in self.state_rules
            ],
        }


def _jsonable_fields(field_set: Mapping[str, Any]) -> dict[str, Any]:
    return {role: value if value == "*" else list(value) for role, value in sorted(field_set.items())}


def _fields(value: Any) -> dict[str, Any]:
    return {str(role): fields if fields == "*" else tuple(str(f) for f in fields)
            for role, fields in (value or {}).items() if not str(role).startswith("x-")}


def parse_resources(raw: Sequence[Mapping[str, Any]] | None) -> dict[str, ResourceDecl]:
    resources: dict[str, ResourceDecl] = {}
    for entry in raw or ():
        name = entry["name"]
        if name in resources:
            raise ValueError(f"duplicate resource: {name}")
        resources[name] = ResourceDecl(
            name=name,
            id_params=tuple(entry["id_params"]),
            schemas=tuple(entry.get("schemas", ())),
            operations=tuple(entry.get("operations", ())),
        )
    return resources


def parse_business_rules(raw: Mapping[str, Any] | None) -> BusinessRules | None:
    if raw is None:
        return None
    return BusinessRules(
        object_bindings=tuple(
            ObjectBinding(b["resource"], b["bound_to"], b.get("owner_field"), b.get("tenant_field"))
            for b in raw.get("object_bindings", ())
        ),
        role_operations=tuple(
            RoleOperations(
                role=r["role"],
                tenants=tuple(r["tenants"]) if r.get("tenants") else None,
                exhaustive=bool(r.get("exhaustive", False)),
                operations=tuple(r.get("operations", ())),
                paths=tuple(r.get("paths", ())),
            )
            for r in raw.get("role_operations", ())
        ),
        field_policy=tuple(
            FieldPolicy(
                resource=p["resource"],
                read=_fields(p.get("read")),
                write=_fields(p.get("write")),
                sensitive=tuple(p.get("sensitive", ())),
                exhaustive=bool(p.get("exhaustive", False)),
            )
            for p in raw.get("field_policy", ())
        ),
        safe_status_overrides={
            str(op): tuple(int(code) for code in codes)
            for op, codes in (raw.get("safe_status_overrides") or {}).items()
        },
        state_rules=tuple(
            StateRule(
                resource=s["resource"],
                state_field=s["state_field"],
                states=tuple(s.get("states", ())),
                initial=tuple(s.get("initial", ())),
                final=tuple(s.get("final", ())),
                transitions=tuple(
                    StateTransition(t["op"], tuple(t["from"]), t["to"]) for t in s.get("transitions", ())
                ),
                single_use=tuple(s.get("single_use", ())),
                exhaustive=bool(s.get("exhaustive", False)),
            )
            for s in raw.get("state_rules", ())
        ),
    )


def drop_undeclared_resources(
    rules: BusinessRules | None, resources: Mapping[str, ResourceDecl], warnings: list[str]
) -> BusinessRules | None:
    """A rule on a resource not in ``resources`` is a warning and is ignored."""
    if rules is None:
        return None

    def keep(items: Iterable[Any], what: str) -> tuple[Any, ...]:
        kept = []
        for item in items:
            if item.resource in resources:
                kept.append(item)
            else:
                warnings.append(f"{what} for undeclared resource {item.resource!r} ignored (declare it in resources)")
        return tuple(kept)

    return BusinessRules(
        object_bindings=keep(rules.object_bindings, "object_binding"),
        role_operations=rules.role_operations,
        field_policy=keep(rules.field_policy, "field_policy"),
        safe_status_overrides=rules.safe_status_overrides,
        state_rules=keep(rules.state_rules, "state_rule"),
    )


def rule_roles(rules: BusinessRules | None) -> set[str]:
    if rules is None:
        return set()
    roles = {r.role for r in rules.role_operations}
    for policy in rules.field_policy:
        roles.update(k for k in (*policy.read, *policy.write) if k != "*")
    return roles


def rule_tenants(rules: BusinessRules | None) -> set[str]:
    if rules is None:
        return set()
    return {t for r in rules.role_operations for t in (r.tenants or ())}


# --- spec resolution: operation references and paths globs -------------------------------

@dataclass(frozen=True)
class SpecResolution:
    """Inventory names resolved against the spec; anything unresolved is a warning, never an error."""

    role_operations: tuple[tuple[RoleOperations, frozenset[str]], ...]   # entry -> operation_ids it allows
    unresolved: tuple[str, ...]                                          # operation references not in the spec
    warnings: tuple[str, ...]
    business_rules: BusinessRules | None = None       # rules with unknown owner/tenant/state fields dropped
    resource_fields: dict[str, frozenset[str]] = field(default_factory=dict)   # resource -> known field paths
    unknown_fields: tuple[tuple[str, str], ...] = ()   # (resource, field) named in the file but not in its schema


def _glob_to_regex(glob: str) -> re.Pattern[str]:
    parts = []
    for token in re.split(r"(\*\*|\*)", glob):
        if token == "**":
            parts.append(".*")
        elif token == "*":
            parts.append("[^/]+")
        else:
            parts.append(re.escape(token))
    return re.compile("^" + "".join(parts) + "$")


def _match_ref(ref: str, operations: Sequence[Any]) -> set[str]:
    if " " in ref:
        method, template = ref.split(" ", 1)
        return {op.operation_id for op in operations
                if op.method.upper() == method.upper() and op.route_template == template}
    return {op.operation_id for op in operations if op.operation_id == ref}


def _match_glob(glob: str, operations: Sequence[Any]) -> set[str]:
    method = None
    path = glob
    if " " in glob:
        method, path = glob.split(" ", 1)
        method = None if method == "*" else method.upper()
    pattern = _glob_to_regex(path)
    return {op.operation_id for op in operations
            if (method is None or op.method.upper() == method) and pattern.match(op.route_template)}


_MAX_SCHEMA_DEPTH = 8


def _schema_field_paths(schema: Any, components: Mapping[str, Any], prefix: str = "",
                        depth: int = 0, seen: tuple[str, ...] = ()) -> set[str]:
    """Dotted property paths of a schema: arrays are looked through, allOf/oneOf/anyOf are merged."""
    if depth >= _MAX_SCHEMA_DEPTH or not isinstance(schema, Mapping):
        return set()
    ref = schema.get("$ref")
    if isinstance(ref, str) and ref.startswith("#/components/schemas/"):
        name = ref.rsplit("/", 1)[-1]
        if name in seen:                      # recursive schema: stop here
            return set()
        return _schema_field_paths(components.get(name), components, prefix, depth + 1, (*seen, name))
    paths: set[str] = set()
    for key in ("allOf", "oneOf", "anyOf"):
        for part in schema.get(key) or ():
            paths |= _schema_field_paths(part, components, prefix, depth + 1, seen)
    if "items" in schema:
        paths |= _schema_field_paths(schema["items"], components, prefix, depth + 1, seen)
    properties = schema.get("properties")
    if isinstance(properties, Mapping):
        for name, child in properties.items():
            path = f"{prefix}.{name}" if prefix else str(name)
            paths.add(path)
            paths |= _schema_field_paths(child, components, path, depth + 1, seen)
    return paths


def _operation_schemas(op: Any) -> list[Any]:
    schemas: list[Any] = []
    for media in ((getattr(op, "request_body", None) or {}).get("content") or {}).values():
        if isinstance(media, Mapping):
            schemas.append(media.get("schema"))
    for by_media in (getattr(op, "response_schemas", None) or {}).values():
        if isinstance(by_media, Mapping):
            schemas.extend(by_media.values())
    return schemas


def resource_field_paths(
    resource: ResourceDecl, operations: Sequence[Any], components: Mapping[str, Any]
) -> frozenset[str] | None:
    """Known fields of a resource: its declared ``schemas``, else the bodies of its declared
    operations. None when neither is available, so its fields cannot be checked."""
    paths: set[str] = set()
    if resource.schemas:
        for ref in resource.schemas:
            paths |= _schema_field_paths({"$ref": ref}, components)
    elif resource.operations:
        for ref in resource.operations:
            for op_id in _match_ref(ref, operations):
                op = next(o for o in operations if o.operation_id == op_id)
                for schema in _operation_schemas(op):
                    paths |= _schema_field_paths(schema, components)
    return frozenset(paths) if paths else None


def _field_known(name: str, known: frozenset[str]) -> bool:
    """A field is known when it is a full path or the last segment of one (``total`` matches ``order.total``)."""
    return name in known or any(path.rsplit(".", 1)[-1] == name for path in known)


def _check_fields(
    rules: BusinessRules, fields_of: Mapping[str, frozenset[str]], warnings: list[str],
) -> tuple[BusinessRules, list[tuple[str, str]]]:
    unknown: list[tuple[str, str]] = []

    def known(resource: str, name: str | None) -> bool:
        return name is None or resource not in fields_of or _field_known(name, fields_of[resource])

    bindings = []
    for binding in rules.object_bindings:
        bad = [f for f in (binding.owner_field, binding.tenant_field) if not known(binding.resource, f)]
        if bad:
            unknown.extend((binding.resource, f) for f in bad)
            warnings.append(f"object_binding {binding.resource!r}: field {bad[0]!r} is not in the resource's schema; ignored")
        else:
            bindings.append(binding)
    states = []
    for rule in rules.state_rules:
        if known(rule.resource, rule.state_field):
            states.append(rule)
        else:
            unknown.append((rule.resource, rule.state_field))
            warnings.append(f"state_rule {rule.resource!r}: state_field {rule.state_field!r} is not in the resource's schema; ignored")
    policies = []
    for policy in rules.field_policy:
        named = {f for side in (policy.read, policy.write) for value in side.values() if value != "*" for f in value}
        bad = {name for name in named | set(policy.sensitive) if not known(policy.resource, name)}
        for name in sorted(bad):
            unknown.append((policy.resource, name))
            warnings.append(f"field_policy {policy.resource!r}: field {name!r} is not in the resource's schema; ignored")

        def keep(side: Mapping[str, Any]) -> dict[str, Any]:
            return {role: value if value == "*" else tuple(f for f in value if f not in bad)
                    for role, value in side.items()}

        policies.append(FieldPolicy(
            resource=policy.resource, read=keep(policy.read), write=keep(policy.write),
            sensitive=tuple(f for f in policy.sensitive if f not in bad), exhaustive=policy.exhaustive,
        ))
    checked = BusinessRules(
        object_bindings=tuple(bindings),
        role_operations=rules.role_operations,
        field_policy=tuple(policies),
        safe_status_overrides=rules.safe_status_overrides,
        state_rules=tuple(states),
    )
    return checked, unknown


def resolve_against_spec(
    rules: BusinessRules | None,
    resources: Mapping[str, ResourceDecl],
    operations: Sequence[Any],
    auth_operations: Iterable[str] = (),
    components: Mapping[str, Any] | None = None,
) -> SpecResolution:
    """Resolve every operation the inventory names, expand ``paths`` globs, and check field names.

    ``operations`` are spec operations with ``operation_id``, ``method`` and
    ``route_template`` (``src.spec.loader.NormalizedOperation``); ``components``
    are the spec's ``components.schemas``. A reference or glob that matches
    nothing is a warning and is ignored. A binding, state rule or ``field_policy``
    field naming a field its resource's schema does not have is a warning and
    is dropped. A resource with no
    schema and no operations is not checked, with one warning.
    """
    components = components or {}
    warnings: list[str] = []
    unresolved: list[str] = []

    def check(ref: str, where: str) -> set[str]:
        found = _match_ref(ref, operations)
        if not found:
            unresolved.append(ref)
            warnings.append(f"{where}: operation {ref!r} is not in the spec; ignored")
        return found

    expanded: list[tuple[RoleOperations, frozenset[str]]] = []
    if rules is not None:
        for entry in rules.role_operations:
            allowed: set[str] = set()
            for ref in entry.operations:
                allowed |= check(ref, f"role_operations[{entry.role}]")
            for glob in entry.paths:
                found = _match_glob(glob, operations)
                if not found:
                    warnings.append(f"role_operations[{entry.role}]: paths glob {glob!r} matches no operation")
                allowed |= found
            expanded.append((entry, frozenset(allowed)))
        for ref in rules.safe_status_overrides:
            check(ref, "safe_status_overrides")
        for rule in rules.state_rules:
            for transition in rule.transitions:
                check(transition.op, f"state_rules[{rule.resource}].transitions")
            for ref in rule.single_use:
                check(ref, f"state_rules[{rule.resource}].single_use")
    for resource in resources.values():
        for ref in resource.operations:
            check(ref, f"resources[{resource.name}].operations")
    for ref in auth_operations:
        check(ref, "auth")

    fields_of: dict[str, frozenset[str]] = {}
    for resource in resources.values():
        paths = resource_field_paths(resource, operations, components)
        if paths is None:
            warnings.append(f"resource {resource.name!r}: no schema or operations to check its fields against")
        else:
            fields_of[resource.name] = paths
    checked, unknown = (rules, []) if rules is None else _check_fields(rules, fields_of, warnings)
    return SpecResolution(
        tuple(expanded), tuple(dict.fromkeys(unresolved)), tuple(warnings),
        business_rules=checked, resource_fields=fields_of, unknown_fields=tuple(unknown),
    )
