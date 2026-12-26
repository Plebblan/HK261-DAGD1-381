"""Turn a created object and what its readback showed into a binding observation, without traffic."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

from src.common.hashing import keyed_hash
from src.planting.targets import TENANT_FIELD, owner_fields, scalar_hashes, tenant_field


@dataclass(frozen=True)
class BindingObservation:
    """One planted object: who created it and what its readback showed."""

    resource: str
    object_id: str
    id_param: str | None                       # item-read parameter naming the object's id
    create_op: str
    producing_event_id: str
    creator_actor: str
    creator_session: str
    creator_role: str | None
    creator_tenant: str | None
    run_tag: str
    owner_field: str | None                    # path whose value equals a creator identifier
    owner_value_hash: str | None               # keyed hash of that value
    tenant_field: str | None                   # key carrying the instance's tenant
    tenant_path_param: str | None              # create-path parameter that carried the tenant
    instance_tenant: str | None                # tenant the instance carries; its keyed hash when only the create reply shows a foreign one
    leaf_hashes: dict[str, str]                # top-level scalar key -> keyed hash, for the owner-constancy rule
    readback_event_ids: tuple[str, ...]
    parent: str | None = None                  # type of the object it was created under
    parent_ids: dict[str, str] = field(default_factory=dict)   # path parameter -> id, for every object above it


@dataclass(frozen=True)
class Readback:
    """What the creator's reads of one created object showed."""

    created: Mapping[str, Any]                 # row of created.jsonl
    shown: Mapping[str, Any]                   # the object as the item read and the list show it, item read first
    event_ids: tuple[str, ...]                 # reads that found the object


def _about_parent(path: str, parent: str | None) -> bool:
    """True for a field that describes the object above (``ticket.owner``, ``ticket_owner``), whose owner says nothing about this one."""
    if parent is None:
        return False
    stem = re.sub(r"[^a-z0-9]", "", parent.lower().rsplit("-", 1)[-1])
    stem = stem[:-3] + "y" if stem.endswith("ies") else stem.rstrip("s")
    *containers, leaf = (re.sub(r"[^a-z0-9]", "", part.lower()) for part in path.split("."))
    return any(c in (stem, f"{stem}s", parent.lower()) for c in containers) or (leaf.startswith(stem) and leaf not in (stem, f"{stem}id"))


def _owner_candidates(readback: Readback, identifiers: Iterable[Any], key: bytes) -> list[str]:
    """Paths that carry a creator identifier, as the reads or else the create reply show them; never the object's own id or a field of its parent."""
    row = readback.created
    identifiers = tuple(identifiers)
    own_id = keyed_hash(str(row["object_id"]), key)
    shown = scalar_hashes(readback.shown, key)
    known = {keyed_hash(str(value), key) for value in identifiers}
    replied = sorted((path for path, digest in row["reply_hashes"].items() if digest in known), key=lambda p: (p.count("."), p))
    id_paths = {path for path, digest in {**row["reply_hashes"], **shown}.items()
                if digest == own_id and path in {row.get("id_param"), "id", "ID", "Id", "uuid", "_id"}}
    return [path for path in dict.fromkeys((*owner_fields(readback.shown, identifiers), *replied)) if path not in id_paths and not _about_parent(path, row.get("parent"))]


def _tenant(readback: Readback, key: bytes) -> tuple[str | None, str | None]:
    """(field, value) of the object's tenant: from the reads, else from the create reply, else the tenant in the create path."""
    row = readback.created
    creator = row.get("creator_tenant")
    name, value = tenant_field(readback.shown, creator)
    if name is None:
        expected = keyed_hash(creator, key) if creator else None
        named = {path: digest for path, digest in sorted(row["reply_hashes"].items()) if TENANT_FIELD.match(path)}
        name = next((path for path, digest in named.items() if digest == expected), next(iter(named), None))
        if name is not None:
            value = creator if named[name] == expected else named[name]
    if value is None and row.get("tenant_path_param"):
        value = creator
    return name, value


def observe(readbacks: Iterable[Readback], identifiers: Mapping[str, Iterable[Any]], key: bytes) -> list[BindingObservation]:
    """Binding observations of one type's confirmed objects.

    The owner field is one that names the creator on every object of the type
    when there is such a field; otherwise each object keeps its best match.
    """
    readbacks = list(readbacks)
    candidates = [_owner_candidates(rb, identifiers.get(rb.created["creator_actor"], ()), key) for rb in readbacks]
    common = [path for path in (candidates[0] if candidates else ()) if all(path in other for other in candidates)]
    out = []
    for readback, own in zip(readbacks, candidates):
        row = readback.created
        owner = (common or own or [None])[0]
        hashes = {**row["reply_hashes"], **scalar_hashes(readback.shown, key)}
        tenant_key, tenant_value = _tenant(readback, key)
        out.append(BindingObservation(
            **{name: row.get(name) for name in ("resource", "object_id", "id_param", "create_op", "producing_event_id", "creator_actor",
                                                "creator_session", "creator_role", "creator_tenant", "run_tag", "tenant_path_param")},
            owner_field=owner, owner_value_hash=hashes.get(owner) if owner else None,
            tenant_field=tenant_key, instance_tenant=tenant_value,
            leaf_hashes={path: digest for path, digest in sorted(hashes.items()) if "." not in path},
            readback_event_ids=readback.event_ids, parent=row.get("parent"), parent_ids=dict(row.get("parent_ids") or {}),
        ))
    return out
