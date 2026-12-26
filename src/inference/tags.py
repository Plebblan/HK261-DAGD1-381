"""Effective destructiveness tag of every operation, as the traffic stages plan with it.

Sources, in order: the learned overlay ``tags.json`` (written by the classify
stage), the create operations the paths show (a POST on a collection whose
objects can be read back on the same path), and the rule for GETs without an
object target in any location (sent as ``read`` unless excluded or named like
a destructive operation and not listed in ``classification.safe_gets``). Everything else is
``unknown``. Reads files; the send decision itself stays in ``send_policy``.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

from src.common.hashing import canonical_fingerprint
from src.inference.send_policy import EffectiveTag, effective_destructiveness

# Name tokens of operations that may be destructive; used when the config lists none.
DEFAULT_DESTRUCTIVE_TOKENS = (
    "delete", "remove", "destroy", "terminate", "reset", "wipe", "purge", "logout", "password",
    "credential", "token", "role", "deactivate", "cancel", "createdb", "init", "seed", "populate", "setup",
)
TAGS_VERSION = "0.1.0"   # version of the tags.json overlay format


def _load(path: Path) -> Any:
    """Parsed JSON file, or None when it does not exist."""
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None


def _tokens_in(text: str, tokens: tuple[str, ...]) -> bool:
    """True when a destructive token appears as a word of an operation id or path."""
    words = set(re.split(r"[^a-z0-9]+", re.sub(r"([a-z])([A-Z])", r"\1_\2", text).lower()))
    return any(token in words for token in tokens)


def create_operations(operations: Mapping[str, Mapping[str, Any]], auth: frozenset[str] = frozenset()) -> frozenset[str]:
    """Operations that create an object of their collection.

    A POST on a collection path counts when the same path has a list read or
    an item read. Without either, the POST may be any action. Operations in
    ``auth`` never count.
    """
    readable = set()
    for record in operations.values():
        if record.get("method") == "GET":
            route = record["route_template"]
            readable.add(route)
            head, _, last = route.rpartition("/")
            if last.startswith("{"):
                readable.add(head)
    return frozenset(op for op, record in operations.items()
                     if record.get("kind") == "create" and op not in auth and record["route_template"] in readable)


@dataclass
class TagBook:
    """Effective tags for one run: learned overlay, create operations and the no-target GET rule."""

    operations: Mapping[str, Mapping[str, Any]]              # resources.json operations
    creates: frozenset[str]                                   # operations that create an object, from ``create_operations``
    learned: dict[str, dict[str, Any]] = field(default_factory=dict)   # operation_id -> tags.json entry
    excluded: frozenset[str] = frozenset()                    # excluded_operations keys
    destructive_tokens: tuple[str, ...] = DEFAULT_DESTRUCTIVE_TOKENS
    safe_gets: frozenset[str] = frozenset()                   # classification.safe_gets keys

    @classmethod
    def load(cls, run_dir: Path, config: Mapping[str, Any]) -> "TagBook":
        """Read the run's analyzer artifacts and learned overlay."""
        artifacts = Path(run_dir) / "artifacts"
        resources = _load(artifacts / "resources.json") or {}
        listed = (_load(artifacts / "operations.json") or {}).get("operations") or []
        auth = frozenset(o["operation_id"] for o in listed if o.get("op_class") == "auth")
        overlay = _load(artifacts / "infer" / "tags.json") or {}
        classification = config.get("classification") or {}
        return cls(
            operations=resources.get("operations") or {},
            creates=create_operations(resources.get("operations") or {}, auth),
            learned=dict(overlay.get("tags") or {}),
            excluded=frozenset(config.get("excluded_operations") or ()),
            destructive_tokens=tuple(classification.get("suspected_destructive_tokens") or DEFAULT_DESTRUCTIVE_TOKENS),
            safe_gets=frozenset(classification.get("safe_gets") or ()),
        )

    def _keys(self, operation_id: str) -> set[str]:
        """The operation id and its ``METHOD /path`` form."""
        record = self.operations.get(operation_id) or {}
        keys = {operation_id}
        if record:
            keys.add(f"{record['method']} {record['route_template']}")
        return keys

    def no_target_get(self, operation_id: str) -> bool:
        """True for a GET without an object target that may be sent as ``read`` before classification.

        A GET has an object target when its path has a parameter other than the
        tenant of a list, when it has an object reference in any location, or
        when one of its query or header parameters takes an id.
        """
        record = self.operations.get(operation_id) or {}
        scope = record.get("tenant_path_params") or () if record.get("kind") == "collection_read" else ()
        if record.get("method") != "GET" or set(record.get("path_params") or ()) - set(scope) or record.get("object_ref") or record.get("target_inputs"):
            return False
        keys = self._keys(operation_id)
        if keys & self.excluded:
            return False
        named_destructive = _tokens_in(operation_id, self.destructive_tokens) or _tokens_in(record["route_template"], self.destructive_tokens)
        return not named_destructive or bool(keys & self.safe_gets)

    def tag(self, operation_id: str) -> EffectiveTag:
        """Effective tag of an operation for planning."""
        learned = (self.learned.get(operation_id) or {}).get("tag")
        if learned is None and self.no_target_get(operation_id):
            learned = "read"
        return effective_destructiveness(learned, producer=operation_id in self.creates and not self._keys(operation_id) & self.excluded)


def write_overlay(path: Path, entries: Mapping[str, Mapping[str, Any]], conflicts: list[Any] | None = None) -> dict[str, Any]:
    """Write ``tags.json`` with a hash over its tags; returns the overlay."""
    tags = {op: dict(entries[op]) for op in sorted(entries)}
    overlay = {"version": TAGS_VERSION, "tags_hash": canonical_fingerprint(tags), "tags": tags, "conflicts": list(conflicts or [])}
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(overlay, indent=2, sort_keys=True), encoding="utf-8")
    return overlay
