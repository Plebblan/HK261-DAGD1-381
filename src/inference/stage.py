"""S5 infer stage, read side only: learn which reads are safe and what lists show.

1. GET first: for every planted type, one fresh sacrificial object is created
   from its recipe and each item read of the type runs twice on it as its
   creator. Paths that differ are volatile and masked; a differing owner,
   tenant or state field, or a different body shape, makes the read
   ``baseline_unstable``. A stable 2xx pair tags the read ``read``.
2. Every GET without an object target that may be sent runs once between
   list snapshots of every planted type; a change tags it by its effect, and
   anything lost from a list stops the stage after a liveness check.
3. List visibility: each list read of a planted type, as every live session
   and as ``anonymous`` where the read is unsecured; records which planted
   objects each viewer sees and with which keys.

Writes are not classified here; operations not reached keep their tag.
Outputs in ``artifacts/infer/``: ``tags.json``, ``volatile_masks.json``,
``projections.jsonl``, ``resource_feedback.jsonl``, ``infer_report.json``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

from src.common.hashing import canonical_fingerprint
from src.common.runfiles import artifacts_dir, read_json, read_jsonl, write_json, write_jsonl
from src.inference.tags import write_overlay
from src.pipeline.aio import run_async
from src.pipeline.context import RunContext, StageResult
from src.planting.targets import find_entry, list_entries, object_id
from src.session import ANONYMOUS, SessionManager, leaves, session_for
from src.spec.loader import load_spec
from src.synth.body import fill_body, pattern_errors, run_tag

STAGE = "classify"             # send-policy stage name


@dataclass
class _Learned:
    """Everything the stage writes."""

    tags: dict[str, dict[str, Any]] = field(default_factory=dict)
    masks: dict[str, dict[str, Any]] = field(default_factory=dict)
    projections: list[dict[str, Any]] = field(default_factory=list)
    unverified: list[str] = field(default_factory=list)       # no-target GETs no actor got a 2xx for
    sacrificial: list[dict[str, Any]] = field(default_factory=list)
    surprise: dict[str, Any] | None = None
    tag_seq: int = 0                                          # counter for sacrificial run tags


def _shape(body: Any) -> tuple[str, ...]:
    """Set of leaf paths of a JSON body."""
    return tuple(sorted({path for path, _ in leaves(body)}))


def _leaf_map(body: Any) -> dict[str, Any]:
    """Leaf path -> value; repeated list paths keep their values in order."""
    result: dict[str, Any] = {}
    for path, value in leaves(body):
        result.setdefault(path, []).append(value)
    return result


def _protected(resource: str, planted: list[Mapping[str, Any]], types: Mapping[str, Any]) -> set[str]:
    """Owner, tenant and state fields of a type: never masked."""
    names = set((types.get(resource) or {}).get("enum_fields") or ())
    for obs in planted:
        if obs["resource"] == resource:
            names.update(k for k in (obs.get("owner_field"), obs.get("tenant_field")) if k)
    return names


async def _get_first(ctx: RunContext, session: SessionManager, resources: Mapping[str, Any], recipes: Mapping[str, Any],
                     planted: list[Mapping[str, Any]], spec_ops: Mapping[str, Any], learned: _Learned) -> None:
    """Step 1 for every planted type with a recipe."""
    types = resources.get("types") or {}
    records = resources.get("operations") or {}
    for resource in sorted(recipes):
        recipe = recipes[resource]
        creator = next((o for o in planted if o["resource"] == resource and session.is_available(o["creator_actor"], o["creator_session"])), None)
        reads = [op for op in (types.get(resource) or {}).get("item_reads") or ()
                 if records[op].get("item_param") is not None
                 and set(records[op]["path_params"]) <= {records[op]["item_param"], *recipe["tenant_path_params"]}]
        if creator is None or not reads:
            continue
        actor, session_id = creator["creator_actor"], creator["creator_session"]
        tenant_values = {p: session.inventory.actors[actor].tenant for p in recipe["tenant_path_params"]}
        learned.tag_seq += 1
        tag = run_tag(ctx.run_id, f"{actor}-s", learned.tag_seq)
        draft = fill_body(spec_ops[recipe["create_op"]], run_tag=tag, har_template=None)
        body = recipe["body_template"]
        if isinstance(body, dict) and recipe.get("tag_path") in body:
            body = {**body, recipe["tag_path"]: tag}
        elif body is None:
            body = draft.body
        errors = pattern_errors(spec_ops[recipe["create_op"]], body)
        if errors:
            learned.sacrificial.append({"resource": resource, "object_id": None, "event_id": None,
                                        "status": None, "reason": "request_body_pattern_error",
                                        "field_errors": errors})
            continue
        sequence = session.next_build_sequence(STAGE)
        created = await session.send(stage=STAGE, operation_id=recipe["create_op"], actor=actor, session_id=session_id,
                                     step={"sequence_id": sequence, "step_idx": 0}, path_values=tenant_values, body=body)
        new_id = object_id(created.json(), recipe.get("id_param"), created.response.headers if created.response else None) if created.ok else None
        learned.sacrificial.append({"resource": resource, "object_id": new_id, "event_id": created.event_id, "status": created.status})
        if new_id is None:
            for op in reads:
                learned.tags.setdefault(op, {"tag": "unknown", "source": "learned", "reason": "no_sacrificial_object",
                                             "evidence": [e for e in [created.event_id] if e], "trust_level": "low"})
            continue
        protected = _protected(resource, planted, types)
        for op in sorted(reads):
            values = {**tenant_values, records[op]["item_param"]: new_id}
            first = await session.send(stage=STAGE, operation_id=op, actor=actor, session_id=session_id,
                                       step={"sequence_id": sequence, "step_idx": 1}, path_values=values)
            second = await session.send(stage=STAGE, operation_id=op, actor=actor, session_id=session_id,
                                        step={"sequence_id": sequence, "step_idx": 2}, path_values=values)
            evidence = [e for e in (created.event_id, first.event_id, second.event_id) if e]
            if not (first.ok and second.ok):
                learned.tags[op] = {"tag": "unknown", "source": "learned", "reason": "read_failed",
                                    "evidence": evidence, "trust_level": "low"}
                continue
            a, b = _leaf_map(first.json()), _leaf_map(second.json())
            differing = sorted(path for path in set(a) | set(b) if a.get(path) != b.get(path))
            unstable_fields = sorted(p for p in differing if any(part.replace("[]", "") in protected for part in p.split(".")))
            unstable = _shape(first.json()) != _shape(second.json()) or bool(unstable_fields)
            learned.masks[op] = {"masked_paths": [p for p in differing if p not in unstable_fields],
                                 "baseline_unstable": unstable, "unstable_paths": unstable_fields,
                                 "protected_fields": sorted(protected), "resource": resource}
            learned.tags[op] = {"tag": "unknown" if unstable else "read", "source": "learned",
                                "reason": "baseline_unstable" if unstable else "two_reads_stable",
                                "evidence": evidence, "trust_level": "medium"}


def unfillable_gets(resources: Mapping[str, Any]) -> list[dict[str, Any]]:
    """GETs whose object id travels outside the path: never sent until the request filler places such ids."""
    out = []
    for op, record in sorted((resources.get("operations") or {}).items()):
        if record.get("method") != "GET":
            continue
        ref = record.get("object_ref")
        if (ref and ref.get("in") != "path") or (ref is None and record.get("target_inputs")):
            out.append({"operation_id": op, "reason": "object_ref_not_fillable",
                        "object_ref": ref, "target_inputs": list(record.get("target_inputs") or ())})
    return out


async def _snapshot(session: SessionManager, resources: Mapping[str, Any], planted: list[Mapping[str, Any]],
                    masks: Mapping[str, Any]) -> dict[str, Any]:
    """Per planted type: ids in the creator's list and a masked hash of each planted entry."""
    types = resources.get("types") or {}
    snap: dict[str, Any] = {}
    for resource in sorted({o["resource"] for o in planted}):
        owner = next((o for o in planted if o["resource"] == resource and session.is_available(o["creator_actor"], o["creator_session"])), None)
        list_op = (types.get(resource) or {}).get("snapshot_pair", {}).get("collection_get")
        if owner is None or list_op is None:
            continue
        tenant = session.inventory.actors[owner["creator_actor"]].tenant
        params = {p: tenant for p in resources["operations"][list_op]["path_params"]}
        result = await session.send(stage=STAGE, operation_id=list_op, actor=owner["creator_actor"],
                                    session_id=owner["creator_session"], path_values=params)
        if not result.ok:
            continue
        masked = {p for m in masks.values() if m.get("resource") == resource for p in m["masked_paths"]}
        entries = list_entries(result.json())
        ids = []
        content = {}
        for obs in planted:
            if obs["resource"] != resource:
                continue
            entry = find_entry(entries, obs["object_id"], obs.get("id_param"))
            if entry is not None:
                ids.append(obs["object_id"])
                content[obs["object_id"]] = canonical_fingerprint({k: v for k, v in entry.items() if k not in masked})
        snap[resource] = {"planted_ids": sorted(ids), "count": len(entries), "content": content}
    return snap


def _effect(before: Mapping[str, Any], after: Mapping[str, Any]) -> str | None:
    """Tag implied by a change between two snapshots, or None when nothing changed."""
    tag = None
    for resource in sorted(set(before) | set(after)):
        b, a = before.get(resource), after.get(resource)
        if b is None or a is None:
            continue
        if set(b["planted_ids"]) - set(a["planted_ids"]) or a["count"] < b["count"]:
            return "terminal"
        if a["count"] > b["count"]:
            tag = tag or "create"
        if any(a["content"].get(i) != b["content"].get(i) for i in a["planted_ids"]):
            tag = "mutate"
    return tag


async def _no_target_gets(session: SessionManager, resources: Mapping[str, Any], planted: list[Mapping[str, Any]],
                          learned: _Learned) -> None:
    """Step 2: run each sendable GET without an object target once, between snapshots."""
    candidates = sorted(op for op in resources.get("operations") or {} if session.tagbook.no_target_get(op))
    before = await _snapshot(session, resources, planted, learned.masks)
    viewers = [(a, s) for a in session.actors() for s in session.sessions(a) if session.is_available(a, s)]
    for op in candidates:
        evidence: list[str] = []
        got_2xx = False
        for actor, session_id in viewers or [(ANONYMOUS, None)]:
            result = await session.send(stage=STAGE, operation_id=op, actor=actor, session_id=session_id)
            if result.event_id:
                evidence.append(result.event_id)
            if result.ok:
                got_2xx = True
                break
        after = await _snapshot(session, resources, planted, learned.masks)
        effect = _effect(before, after)
        before = after
        if effect is not None:
            learned.tags[op] = {"tag": effect, "source": "learned", "reason": "changed_lists", "evidence": evidence, "trust_level": "medium"}
            if effect == "terminal":
                ready = await session.ready_check(stage=STAGE)
                learned.surprise = {"operation_id": op, "evidence": evidence, "ready_check": ready}
                return
        elif got_2xx:
            learned.tags[op] = {"tag": "read", "source": "learned", "reason": "no_change", "evidence": evidence, "trust_level": "medium"}
        else:
            learned.unverified.append(op)


async def _visibility(session: SessionManager, resources: Mapping[str, Any], planted: list[Mapping[str, Any]],
                      learned: _Learned) -> None:
    """Step 3: who sees which planted object in each list read of its type, and with which keys."""
    types = resources.get("types") or {}
    records = resources.get("operations") or {}
    for resource in sorted({o["resource"] for o in planted}):
        objects = [o for o in planted if o["resource"] == resource]
        tenant_params = set()
        for o in objects:
            tenant_params.update([o["tenant_path_param"]] if o.get("tenant_path_param") else [])
        for list_op in sorted((types.get(resource) or {}).get("collection_reads") or ()):
            record = records[list_op]
            if set(record["path_params"]) - tenant_params:
                continue
            viewers = [(a, s) for a in session.actors() for s in session.sessions(a) if session.is_available(a, s)]
            if not record["secured"]:
                viewers.append((ANONYMOUS, None))
            for actor, session_id in viewers:
                actor_cfg = session.inventory.actors[actor]
                params = {p: actor_cfg.tenant for p in record["path_params"]}
                if any(v is None for v in params.values()):
                    continue
                result = await session.send(stage=STAGE, operation_id=list_op, actor=actor, session_id=session_id, path_values=params)
                entries = list_entries(result.json()) if result.ok else []
                own_visible = any(find_entry(entries, o["object_id"], o.get("id_param")) is not None
                                  for o in objects if o["creator_actor"] == actor)
                for obs in objects:
                    entry = find_entry(entries, obs["object_id"], obs.get("id_param")) if result.ok else None
                    learned.projections.append({
                        "resource": resource, "list_op": list_op, "object_id": obs["object_id"],
                        "creator_actor": obs["creator_actor"], "creator_tenant": obs.get("creator_tenant"),
                        "viewer_actor": actor, "viewer_session": session_id,
                        "viewer_role": actor_cfg.role, "viewer_tenant": actor_cfg.tenant,
                        "status": result.status, "found": entry is not None,
                        "keys": sorted(str(k) for k in entry) if entry is not None else [],
                        "own_planted_visible": own_visible, "event_id": result.event_id,
                    })
    learned.projections.sort(key=lambda p: (p["resource"], p["list_op"], p["object_id"], p["viewer_actor"], str(p["viewer_session"])))


async def _infer(ctx: RunContext, session: SessionManager, resources: Mapping[str, Any], recipes: Mapping[str, Any],
                 planted: list[Mapping[str, Any]], spec_ops: Mapping[str, Any]) -> tuple[_Learned, dict[str, Any]]:
    """Run the three steps in order."""
    learned = _Learned()
    ready = await session.ready_check(stage=STAGE)
    session.announce(ready, ctx.progress)
    if ctx.isolation_mode != "read_only":
        ctx.progress.update(done=1, total=3, label="step get-first")
        await _get_first(ctx, session, resources, recipes, planted, spec_ops, learned)
    ctx.progress.update(done=2, total=3, label="step no-target GETs")
    await _no_target_gets(session, resources, planted, learned)
    if learned.surprise is None:
        ctx.progress.update(done=3, total=3, label="step list visibility")
        await _visibility(session, resources, planted, learned)
    return learned, ready


def stage_infer(ctx: RunContext) -> StageResult:
    """Classify the reads the F1 probes need and observe list visibility."""
    artifacts = Path(ctx.run_dir) / "artifacts"
    out = artifacts_dir(ctx.run_dir, "infer")
    resources = read_json(artifacts / "resources.json", {})
    recipes = (read_json(artifacts / "plant" / "recipes.json", {}) or {}).get("recipes", {})
    planted = read_jsonl(artifacts / "plant" / "planted.jsonl")
    session = session_for(ctx)
    spec_ops = {op.operation_id: op for op in load_spec(ctx.inputs["openapi"]).operations}
    learned, ready = run_async(ctx, _infer(ctx, session, resources, recipes, planted, spec_ops))

    overlay = write_overlay(out / "tags.json", learned.tags)
    write_json(out / "volatile_masks.json", {"masks": dict(sorted(learned.masks.items()))})
    write_jsonl(out / "projections.jsonl", learned.projections)
    write_jsonl(out / "resource_feedback.jsonl", [])
    counts: dict[str, int] = {}
    for entry in learned.tags.values():
        counts[entry["tag"]] = counts.get(entry["tag"], 0) + 1
    skipped = unfillable_gets(resources)
    report = {"tags": counts, "unverified_no_target_gets": sorted(learned.unverified), "skipped": skipped,
              "sacrificial_objects": learned.sacrificial, "surprise": learned.surprise, "ready_check": ready,
              "writes_classified": False, "tags_hash": overlay["tags_hash"]}
    write_json(out / "infer_report.json", report)
    return StageResult("infer", outputs={"infer": str(out)},
                       metrics={"learned_tags": len(learned.tags), "read": counts.get("read", 0),
                                "projections": len(learned.projections), "skipped": len(skipped),
                                "surprise": learned.surprise is not None,
                                "tags_hash": overlay["tags_hash"]})
