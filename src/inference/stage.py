"""S5 infer stage, read side only: learn which reads are safe, confirm what S4 created, and learn what lists show.

1. GET first: every GET whose object id is in the path runs twice, as the
   creator, on an object created only for this test (under a parent created
   for it when its type is nested), between two snapshots of the lists. Values sent at creation, the id, and owner, tenant and state
   fields may not move. Other differences are volatile and masked. Any other
   effect decides the tag; damage outside the object stops the tests.
2. Confirm: each object S4 created is read once by its creator, with a GET
   from step 1 that is a read and shows the object, and looked up in the list
   of its type. An object that neither finds is not planted.
3. Every GET without an object target that may be sent runs once between
   list snapshots; a change tags it by its effect, and anything lost from a
   list stops the stage after a liveness check.
4. List visibility: each list read of a planted type, as every live session
   and as ``anonymous`` where the read is unsecured; records which planted
   objects each viewer sees and with which keys.

Writes are not classified here. Every operation ends as a tag, as
``unverified`` (sent, no usable answer) or in ``held_back`` with a reason.
Outputs in ``artifacts/infer/``: ``planted.jsonl``, ``unplanted.json``,
``tags.json``, ``volatile_masks.json``, ``projections.jsonl``,
``resource_feedback.jsonl``, ``infer_report.json``.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Mapping

from src.common.hashing import keyed_hash
from src.common.runfiles import artifacts_dir, read_json, read_jsonl, write_json, write_jsonl
from src.inference.confirm import BindingObservation, Readback, observe
from src.inference.held_back import by_reason, held_back, object_in_path
from src.inference.tags import write_overlay
from src.inference.volatility import StableFields, compare_reads, leaf_map, list_effect as _effect, most_restrictive, snapshot_noise
from src.pipeline.aio import run_async
from src.pipeline.context import RunContext, StageResult
from src.planting.targets import find_entry, list_entries, locate, object_id, owner_fields, tenant_field
from src.session import ANONYMOUS, SessionManager, leaves, session_for
from src.spec.loader import load_spec
from src.synth.body import fill_body, pattern_errors, run_tag

STAGE = "classify"             # send-policy stage name
GONE = (404, 410)              # statuses of an object that no longer exists


@dataclass
class _Learned:
    """Everything the stage writes."""

    tags: dict[str, dict[str, Any]] = field(default_factory=dict)
    masks: dict[str, dict[str, Any]] = field(default_factory=dict)
    planted: list[BindingObservation] = field(default_factory=list)
    unplanted: list[dict[str, Any]] = field(default_factory=list)
    feedback: list[dict[str, Any]] = field(default_factory=list)
    projections: list[dict[str, Any]] = field(default_factory=list)
    unverified: dict[str, int | None] = field(default_factory=dict)    # operation sent without a usable answer -> last status
    unreached: dict[str, str] = field(default_factory=dict)            # operation the run did not get to -> reason
    sacrificial: list[dict[str, Any]] = field(default_factory=list)
    creatable: set[str] = field(default_factory=set)                   # types the stage could create an object of
    ignored: dict[str, set[str]] = field(default_factory=dict)         # type -> list fields that change by themselves
    surprise: dict[str, Any] | None = None
    tag_seq: int = 0                                                   # counter for throwaway run tags


@dataclass
class _Throwaway:
    """An object created only to test the reads of its type."""

    resource: str
    object_id: str
    id_param: str | None
    actor: str
    session_id: str
    sequence: str                              # build sequence it was created in
    event_id: str
    run_tag: str
    sent: Any                                  # body it was created with
    reply: Any                                 # create reply
    parent_ids: dict[str, str]                 # path parameter -> id, for every object above it
    steps: int                                 # requests of the sequence so far; the next step index


def _unreached(ctx: RunContext, result: Any) -> str | None:
    """Why a request was not sent, or None when it was."""
    if ctx.control is not None and ctx.control.snapshot().stopped:
        return "stopped"
    if result.actor_unavailable or (result.response is not None and result.response.gateway_verdict == "dry_run"):
        return "actor_unavailable"
    if result.response is not None and "budget" in str(result.response.gateway_reason or ""):
        return "budget_exhausted"
    return None


def _available(session: SessionManager, rows: list[Mapping[str, Any]], resource: str) -> Mapping[str, Any] | None:
    """First object of a type whose creator still has a live session."""
    return next((o for o in rows if o["resource"] == resource and session.is_available(o["creator_actor"], o["creator_session"])), None)


def _stable_fields(obj: _Throwaway, bodies: list[Any], entry: Mapping[str, Any] | None, states: list[str], actor: Any) -> StableFields:
    """Fields of the object that no read may change, with its owner and tenant fields as any reply names them."""
    parties: set[str] = set()
    shown = [(locate(body, obj.object_id, obj.id_param) or ("", body))[1] for body in (obj.reply, *bodies)]
    for node in (*shown, entry):
        if isinstance(node, Mapping):
            parties.update(owner_fields(node, actor.identifiers))
            tenant_key, _ = tenant_field(node, actor.tenant)
            parties.update([tenant_key] if tenant_key else [])
    ids = {key for node in shown if isinstance(node, Mapping) for key, value in node.items()
           if str(value) == obj.object_id and key in {obj.id_param, "id", "ID", "Id", "uuid", "_id"}}
    return StableFields(created=frozenset({path for path, _ in leaves(obj.sent) if path} | ids),
                        parties=frozenset(parties - ids), states=frozenset(states))


def _shows(body: Any, obj: _Throwaway) -> bool:
    """True when a reply carries the object's id or its run tag."""
    return locate(body, obj.object_id, obj.id_param) is not None or any(obj.run_tag in str(value) for _, value in leaves(body))


async def _throwaway(ctx: RunContext, session: SessionManager, recipes: Mapping[str, Any], resource: str, creator: Mapping[str, Any],
                     spec_ops: Mapping[str, Any], learned: _Learned) -> tuple[_Throwaway | None, str | None]:
    """Create one object from its recipe, and first the objects above it; returns it, or None and why the run could not reach the create."""
    recipe = recipes[resource]
    actor, session_id = creator["creator_actor"], creator["creator_session"]
    above: _Throwaway | None = None
    if recipe.get("parent"):
        above, reason = await _throwaway(ctx, session, recipes, recipe["parent"], creator, spec_ops, learned)
        if above is None:
            return None, reason
    parent_ids = {**above.parent_ids, recipe["parent_param"]: above.object_id} if above is not None else {}
    learned.tag_seq += 1
    tag = run_tag(ctx.run_id, f"{actor}-s", learned.tag_seq)
    body = recipe["body_template"]
    if isinstance(body, dict) and recipe.get("tag_path") in body:
        body = {**body, recipe["tag_path"]: tag}
    elif body is None:
        body = fill_body(spec_ops[recipe["create_op"]], run_tag=tag, har_template=None).body
    errors = pattern_errors(spec_ops[recipe["create_op"]], body)
    if errors:
        learned.sacrificial.append({"resource": resource, "object_id": None, "event_id": None, "status": None,
                                    "reason": "request_body_pattern_error", "field_errors": errors})
        return None, None
    sequence, step = (above.sequence, above.steps) if above is not None else (session.next_build_sequence(STAGE), 0)
    tenant = session.inventory.actors[actor].tenant
    created = await session.send(stage=STAGE, operation_id=recipe["create_op"], actor=actor, session_id=session_id,
                                 step={"sequence_id": sequence, "step_idx": step},
                                 path_values={**{p: tenant for p in recipe["tenant_path_params"]}, **parent_ids}, body=body)
    new_id = object_id(created.json(), recipe.get("id_param"), created.response.headers, sent=body) if created.ok and created.response else None
    learned.sacrificial.append({"resource": resource, "object_id": new_id, "event_id": created.event_id, "status": created.status})
    if new_id is None:
        return None, _unreached(ctx, created)
    learned.creatable.add(resource)
    return _Throwaway(resource, new_id, recipe.get("id_param"), actor, session_id, sequence, str(created.event_id), tag, body,
                      created.json(), parent_ids, step + 1), None


def _usable_list(list_op: str | None, records: Mapping[str, Any], learned: _Learned) -> bool:
    """True when a list read may be used: one with an object's id in its path only after it was tested as a read."""
    if list_op is None:
        return False
    return not records[list_op].get("item_param") or (learned.tags.get(list_op) or {}).get("tag") == "read"


async def _snapshot(session: SessionManager, resources: Mapping[str, Any], known: list[Mapping[str, Any]], learned: _Learned) -> dict[str, Any]:
    """Per type of ``known``: size of one list, and the ids and values of the known objects in it.

    The list is the first creator's; for a type nested under another, it is the
    list the newest known object is in.
    """
    types = resources.get("types") or {}
    snap: dict[str, Any] = {}
    for resource in sorted({o["resource"] for o in known}):
        owner = _available(session, known[::-1] if (types.get(resource) or {}).get("parent") else known, resource)
        list_op = (types.get(resource) or {}).get("snapshot_pair", {}).get("collection_get")
        if owner is None or not _usable_list(list_op, resources["operations"], learned):
            continue
        tenant = session.inventory.actors[owner["creator_actor"]].tenant
        params = {**{p: tenant for p in resources["operations"][list_op]["path_params"]}, **(owner.get("parent_ids") or {})}
        result = await session.send(stage=STAGE, operation_id=list_op, actor=owner["creator_actor"],
                                    session_id=owner["creator_session"], path_values=params)
        if not result.ok:
            continue
        entries = list_entries(result.json())
        content = {o["object_id"]: leaf_map(entry) for o in known if o["resource"] == resource
                   and (entry := find_entry(entries, o["object_id"], o.get("id_param"))) is not None}
        snap[resource] = {"planted_ids": sorted(content), "count": len(entries), "content": content}
    return snap


async def _surprise(session: SessionManager, learned: _Learned, operation_id: str, evidence: list[str]) -> None:
    """Record damage outside the object under test, with a liveness check of every session."""
    ready = await session.ready_check(stage=STAGE)
    learned.surprise = {"operation_id": operation_id, "evidence": evidence, "ready_check": ready}


async def _get_first(ctx: RunContext, session: SessionManager, resources: Mapping[str, Any], recipes: Mapping[str, Any],
                     created: list[Mapping[str, Any]], spec_ops: Mapping[str, Any], learned: _Learned) -> None:
    """Step 1: every GET with its object id in the path, type by type, a nested type after the type above it."""
    records = resources.get("operations") or {}
    states = {name: list(entry.get("enum_fields") or ()) for name, entry in (resources.get("types") or {}).items()}
    known = list(created)
    for resource in sorted(recipes, key=lambda name: (len(recipes[name]["chain"]), name)):
        recipe = recipes[resource]
        reads = sorted(op for op, r in records.items() if r["type"] == resource and r["method"] == "GET" and object_in_path(r)
                       and not {op, f"GET {r['route_template']}"} & session.tagbook.excluded
                       and set(r["path_params"]) <= {r["item_param"], *recipe["tenant_path_params"], *recipe["parent_params"]})
        creator = _available(session, created, resource)
        if not reads or creator is None:
            learned.unreached.update({op: "actor_unavailable" for op in reads})
            continue
        obj: _Throwaway | None = None
        before: dict[str, Any] = {}
        for op in reads:
            if learned.surprise is not None:
                learned.unreached[op] = "stopped"
                continue
            if obj is None:
                obj, reason = await _throwaway(ctx, session, recipes, resource, creator, spec_ops, learned)
                if obj is None:
                    learned.unreached.update({o: reason for o in reads if reason and o not in learned.tags and o not in learned.unverified})
                    break
                known.append({"resource": resource, "object_id": obj.object_id, "id_param": obj.id_param,
                              "creator_actor": obj.actor, "creator_session": obj.session_id,
                              "parent_ids": obj.parent_ids})
                first_look, before = await _snapshot(session, resources, known, learned), await _snapshot(session, resources, known, learned)
                for name, paths in snapshot_noise(first_look, before).items():
                    learned.ignored.setdefault(name, set()).update(paths)
            before = await _test_read(ctx, session, resources, op, obj, before, known, states.get(resource, []), learned)
            if (learned.tags.get(op) or {}).get("tag") not in (None, "read"):
                known = [o for o in known if (o["resource"], o["object_id"]) != (resource, obj.object_id)]
                obj = None


async def _test_read(ctx: RunContext, session: SessionManager, resources: Mapping[str, Any], op: str, obj: _Throwaway,
                     before: dict[str, Any], known: list[Mapping[str, Any]], states: list[str], learned: _Learned) -> dict[str, Any]:
    """Run one GET twice on ``obj`` and record its tag, or why it has none; returns the list snapshot taken afterwards."""
    record = resources["operations"][op]
    actor = session.inventory.actors[obj.actor]
    values = {**{p: actor.tenant for p in record["path_params"]}, **obj.parent_ids, record["item_param"]: obj.object_id}
    replies = []
    for _ in range(2):
        replies.append(await session.send(stage=STAGE, operation_id=op, actor=obj.actor, session_id=obj.session_id,
                                          step={"sequence_id": obj.sequence, "step_idx": obj.steps}, path_values=values))
        obj.steps += 1
    first, second = replies
    after = await _snapshot(session, resources, known, learned)
    evidence = [obj.event_id, *(r.event_id for r in replies if r.event_id)]
    entry = (before.get(obj.resource) or {}).get("content", {}).get(obj.object_id)
    stable = _stable_fields(obj, [r.json() for r in replies if r.ok], {k: v[0] for k, v in entry.items()} if entry else None, states, actor)
    comparison = None
    prefix = (locate(first.json(), obj.object_id, obj.id_param) or ("", None))[0]
    if first.ok and second.ok:
        comparison = compare_reads(first.json(), second.json(), stable.under(prefix))
        inner = {path[len(prefix) + 1:] if prefix and path.startswith(f"{prefix}.") else path for path in comparison.masked}
        learned.ignored.setdefault(obj.resource, set()).update(inner)
    on_lists = _effect(before, after, own=(obj.resource, obj.object_id), ignored=learned.ignored, stable=stable)
    vanished = "terminal_planted" if first.ok and second.status in GONE else None
    effect = most_restrictive([on_lists, vanished, comparison.effect if comparison else None])
    if comparison is None and effect is None:
        failed = second if first.ok else first
        reason = _unreached(ctx, failed)
        if reason is not None:
            learned.unreached[op] = reason
        else:
            learned.unverified[op] = failed.status
        return after
    if comparison is not None:
        shown = dict(leaves(first.json()))
        learned.masks[op] = {
            "masked_paths": list(comparison.masked), "unstable_paths": list(comparison.changed),
            "baseline_unstable": bool(comparison.changed) or not comparison.same_shape,
            "protected_fields": sorted(stable.created | stable.parties | stable.states), "resource": obj.resource,
            "created_value_differs": sorted(
                path for path, value in leaves(obj.sent)
                if (at := f"{prefix}.{path}" if prefix else path) in shown and keyed_hash(shown[at], ctx.run_key) != keyed_hash(value, ctx.run_key)),
        }
    learned.tags[op] = {"tag": effect or "read", "source": "learned", "reason": "effect_observed" if effect else "two_reads_stable",
                        "evidence": evidence, "trust_level": "medium",
                        "shows_object": first.ok and _shows(first.json(), obj)}
    if effect == "terminal":
        await _surprise(session, learned, op, evidence)
    return after


async def _confirm(ctx: RunContext, session: SessionManager, resources: Mapping[str, Any], created: list[Mapping[str, Any]],
                   learned: _Learned) -> None:
    """Step 2: read back what S4 created; found objects become binding observations, the rest is reported."""
    records = resources.get("operations") or {}
    identifiers = {label: tuple(actor.identifiers) for label, actor in session.inventory.actors.items()}
    for resource in sorted({row["resource"] for row in created}):
        rows = [row for row in created if row["resource"] == resource]
        pair = (resources["types"].get(resource) or {}).get("snapshot_pair") or {}
        item_reads = sorted((op for op, tag in learned.tags.items() if tag["tag"] == "read" and tag.get("shows_object")
                             and records[op]["type"] == resource), key=lambda op: (op != pair.get("item_get"), op))
        list_op = pair.get("collection_get") if _usable_list(pair.get("collection_get"), records, learned) else None
        lists: dict[tuple[Any, ...], Any] = {}                  # (actor, session, ids above) -> reply
        found: list[Readback] = []
        misses: list[str] = []
        both: list[str] | None = None
        for row in rows:
            actor, session_id = row["creator_actor"], row["creator_session"]
            tenant = session.inventory.actors[actor].tenant
            above = row.get("parent_ids") or {}
            sequence = session.next_build_sequence(STAGE)
            shown: dict[str, Any] = {}
            events: list[str] = []
            missed = "not_observable"
            if list_op is not None:
                key = (actor, session_id, *sorted(above.items()))
                if key not in lists:
                    lists[key] = await session.send(
                        stage=STAGE, operation_id=list_op, actor=actor, session_id=session_id, step={"sequence_id": sequence, "step_idx": 0},
                        path_values={**{p: tenant for p in records[list_op]["path_params"]}, **above})
                listed = lists[key]
                missed = _unreached(ctx, listed) or missed
                entry = find_entry(list_entries(listed.json()), row["object_id"], row.get("id_param")) if listed.ok else None
                if entry is not None:
                    shown.update(entry)
                    events.append(listed.event_id)
            if item_reads:
                record = records[item_reads[0]]
                reply = await session.send(
                    stage=STAGE, operation_id=item_reads[0], actor=actor, session_id=session_id, step={"sequence_id": sequence, "step_idx": 1},
                    path_values={**{p: tenant for p in record["path_params"]}, **above, record["item_param"]: row["object_id"]})
                missed = _unreached(ctx, reply) or missed
                node = locate(reply.json(), row["object_id"], row.get("id_param")) if reply.ok else None
                tagged = reply.ok and any(row["run_tag"] in str(value) for _, value in leaves(reply.json()))
                if node is not None or tagged:
                    shown.update(node[1] if node is not None else reply.json() if isinstance(reply.json(), dict) else {})
                    events.append(reply.event_id)
            if not events:
                misses.append(missed)
                continue
            if len(events) == 2 and both is None:
                both = [row["producing_event_id"], *events]
            found.append(Readback(row, shown, tuple(events)))
        learned.planted.extend(observe(found, identifiers, ctx.run_key))
        if both is not None:
            learned.feedback.append({"resource": resource, "fact": "snapshot_pair_confirmed", "collection_get": list_op,
                                     "item_get": item_reads[0], "evidence": both})
        if not found:
            learned.unplanted.append({"operation_id": rows[0]["create_op"], "resource": resource, "reason": sorted(misses)[0],
                                      "reasons": sorted(set(misses))})


async def _no_target_gets(ctx: RunContext, session: SessionManager, resources: Mapping[str, Any], planted: list[Mapping[str, Any]],
                          learned: _Learned) -> None:
    """Step 3: run each sendable GET without an object target once, between snapshots."""
    candidates = sorted(op for op in resources.get("operations") or {} if session.tagbook.no_target_get(op))
    if learned.surprise is not None:
        learned.unreached.update({op: "stopped" for op in candidates})
        return
    before = await _snapshot(session, resources, planted, learned)
    viewers = [(a, s) for a in session.actors() for s in session.sessions(a) if session.is_available(a, s)]
    for n, op in enumerate(candidates):
        evidence: list[str] = []
        result = None
        scope = resources["operations"][op]["path_params"]
        for actor, session_id in viewers or [(ANONYMOUS, None)]:
            tenant = session.inventory.actors[actor].tenant
            if scope and tenant is None:
                continue
            result = await session.send(stage=STAGE, operation_id=op, actor=actor, session_id=session_id, path_values={p: tenant for p in scope})
            if result.event_id:
                evidence.append(result.event_id)
            if result.ok:
                break
        if result is None:
            learned.unreached[op] = "actor_unavailable"
            continue
        after = await _snapshot(session, resources, planted, learned)
        effect = _effect(before, after, ignored=learned.ignored)
        before = after
        if effect is not None:
            learned.tags[op] = {"tag": effect, "source": "learned", "reason": "changed_lists", "evidence": evidence, "trust_level": "medium"}
            if effect == "terminal":
                await _surprise(session, learned, op, evidence)
                learned.unreached.update({later: "stopped" for later in candidates[n + 1:]})
                return
        elif result.ok:
            learned.tags[op] = {"tag": "read", "source": "learned", "reason": "no_change", "evidence": evidence, "trust_level": "medium"}
        elif (reason := _unreached(ctx, result)) is not None:
            learned.unreached[op] = reason
        else:
            learned.unverified[op] = result.status


def _list_scopes(record: Mapping[str, Any], objects: list[Mapping[str, Any]]) -> list[tuple[dict[str, str], list[Mapping[str, Any]]]]:
    """(ids for the list's path, objects expected in it): one list for a flat type, one per creator for a nested one."""
    if not record.get("item_param"):
        return [({}, objects)]
    first: dict[str, dict[str, str]] = {}
    for obj in objects:
        first.setdefault(obj["creator_actor"], obj.get("parent_ids") or {})
    return [(above, [o for o in objects if (o.get("parent_ids") or {}) == above]) for _, above in sorted(first.items())]


async def _visibility(session: SessionManager, resources: Mapping[str, Any], planted: list[Mapping[str, Any]],
                      learned: _Learned) -> None:
    """Step 4: who sees which planted object in each list read of its type, and with which keys."""
    types = resources.get("types") or {}
    records = resources.get("operations") or {}
    for resource in sorted({o["resource"] for o in planted}):
        of_type = [o for o in planted if o["resource"] == resource]
        tenant_params = {o["tenant_path_param"] for o in of_type if o.get("tenant_path_param")}
        for list_op in sorted((types.get(resource) or {}).get("collection_reads") or ()):
            record = records[list_op]
            if not _usable_list(list_op, records, learned):
                continue
            viewers = [(a, s) for a in session.actors() for s in session.sessions(a) if session.is_available(a, s)]
            if not record["secured"]:
                viewers.append((ANONYMOUS, None))
            for above, objects in _list_scopes(record, of_type):
                if set(record["path_params"]) - tenant_params - set(above):
                    continue
                for actor, session_id in viewers:
                    actor_cfg = session.inventory.actors[actor]
                    params = {**{p: actor_cfg.tenant for p in record["path_params"]}, **above}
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
                 created: list[Mapping[str, Any]], spec_ops: Mapping[str, Any]) -> tuple[_Learned, dict[str, Any]]:
    """Run the four steps in order."""
    learned = _Learned()
    ready = await session.ready_check(stage=STAGE)
    session.announce(ready, ctx.progress)
    if ctx.isolation_mode != "read_only":
        ctx.progress.update(done=1, total=4, label="step get-first")
        await _get_first(ctx, session, resources, recipes, created, spec_ops, learned)
        ctx.progress.update(done=2, total=4, label="step confirm objects")
        await _confirm(ctx, session, resources, created, learned)
    planted = [asdict(obs) for obs in learned.planted]
    ctx.progress.update(done=3, total=4, label="step no-target GETs")
    await _no_target_gets(ctx, session, resources, planted, learned)
    if learned.surprise is None:
        ctx.progress.update(done=4, total=4, label="step list visibility")
        await _visibility(session, resources, planted, learned)
    if not ready["live"]:
        for op, record in (resources.get("operations") or {}).items():
            if object_in_path(record):
                learned.unreached.setdefault(op, "actor_unavailable")
    return learned, ready


def stage_infer(ctx: RunContext) -> StageResult:
    """Classify the reads the probes need, confirm the created objects and observe list visibility."""
    artifacts = Path(ctx.run_dir) / "artifacts"
    out = artifacts_dir(ctx.run_dir, "infer")
    resources = read_json(artifacts / "resources.json", {})
    recipes = (read_json(artifacts / "plant" / "recipes.json", {}) or {}).get("recipes", {})
    created = read_jsonl(artifacts / "plant" / "created.jsonl")
    session = session_for(ctx)
    operations = load_spec(ctx.inputs["openapi"]).operations
    spec_ops = {op.operation_id: op for op in operations}
    learned, ready = run_async(ctx, _infer(ctx, session, resources, recipes, created, spec_ops))

    overlay = write_overlay(out / "tags.json", learned.tags)
    write_jsonl(out / "planted.jsonl", [asdict(obs) for obs in learned.planted])
    write_json(out / "unplanted.json", {"unplanted": learned.unplanted})
    write_json(out / "volatile_masks.json", {"masks": dict(sorted(learned.masks.items()))})
    write_jsonl(out / "projections.jsonl", learned.projections)
    write_jsonl(out / "resource_feedback.jsonl", learned.feedback)
    counts: dict[str, int] = {}
    for entry in learned.tags.values():
        counts[entry["tag"]] = counts.get(entry["tag"], 0) + 1
    records = resources.get("operations") or {}
    held = held_back(
        operations, records, done=(*learned.tags, *learned.unverified), excluded=session.tagbook.excluded,
        auth=session.inventory.auth_operations(), read_only=ctx.isolation_mode == "read_only",
        sendable=[op for op in records if session.tagbook.no_target_get(op)], unreached=learned.unreached, creatable=learned.creatable)
    held_counts = by_reason(held)
    report = {"tags": counts, "unverified": [{"operation_id": op, "status": status} for op, status in sorted(learned.unverified.items())],
              "held_back": held, "held_back_by_reason": held_counts, "planted_objects": len(learned.planted),
              "planted_types": sorted({obs.resource for obs in learned.planted}),
              "sacrificial_objects": learned.sacrificial, "surprise": learned.surprise, "ready_check": ready,
              "writes_classified": False, "tags_hash": overlay["tags_hash"]}
    write_json(out / "infer_report.json", report)
    if held:
        ctx.progress.notice(f"held back: {len(held)} of {len(operations)} operations ("
                            + ", ".join(f"{reason} {n}" for reason, n in held_counts.items()) + ")")
    if ctx.store is not None:
        counters = {"skipped_by_config": len(held), "unplanted_operations": len(learned.unplanted)}
        ctx.store.add_run_counters(run_id=ctx.run_id, counters={name: n for name, n in counters.items() if n})
    return StageResult("infer", outputs={"infer": str(out)},
                       metrics={"learned_tags": len(learned.tags), "read": counts.get("read", 0),
                                "planted_objects": len(learned.planted), "projections": len(learned.projections),
                                "held_back": len(held), "surprise": learned.surprise is not None,
                                "tags_hash": overlay["tags_hash"]})
