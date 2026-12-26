"""S4 plant stage: create objects whose creator is known, and record how to create more.

For every creatable type, each live actor creates two objects (spread over
its sessions) with a run-tagged body. The stage only creates: it never reads
an object back, because no GET with an object id has been tested yet. Whether
an object is planted is decided by the infer stage. In ``read_only`` mode
nothing is created. An object that lives under another one is created under
an object the same actor created before. Writes ``artifacts/plant/``: ``created.jsonl``,
``recipes.json``, ``unplanted.json`` and ``plant_report.json``.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from src.common.hashing import keyed_hash
from src.common.runfiles import artifacts_dir, read_json, write_json, write_jsonl
from src.pipeline.aio import run_async
from src.pipeline.context import RunContext, StageResult
from src.planting.targets import PlantTarget, locate, object_id, scalar_hashes, select_targets
from src.session import SessionManager, leaves, session_for
from src.spec.loader import load_spec
from src.synth.body import fill_body, pattern_errors, run_tag

OBJECTS_PER_ACTOR = 2          # objects each actor creates per type
STAGE = "plant"                # send-policy stage name


@dataclass(frozen=True)
class CreatedObject:
    """One create answered with 2xx; it counts as planted once the infer stage has found it."""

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
    tenant_path_param: str | None              # create-path parameter that carried the tenant
    created_hashes: dict[str, str]             # path of each value sent -> keyed hash (the reply's value when it shows one)
    reply_hashes: dict[str, str]               # path of each scalar of the create reply -> keyed hash
    parent: str | None = None                  # type of the object it was created under
    parent_ids: dict[str, str] = field(default_factory=dict)   # path parameter -> id, for every object above it


@dataclass
class _Attempt:
    """Plan of one create, possibly retried once after the other targets."""

    target: PlantTarget
    actor: str
    session_id: str
    n: int                                     # per-actor object counter for the run tag
    k: int = 0                                 # which of the actor's objects of the type this is
    retried: bool = False
    field_errors: dict[str, str] = field(default_factory=dict)


@dataclass
class _State:
    """What the stage has learned so far."""

    created: list[CreatedObject] = field(default_factory=list)
    recipes: dict[str, dict[str, Any]] = field(default_factory=dict)
    failures: dict[str, list[dict[str, Any]]] = field(default_factory=dict)   # resource -> failed attempts
    budget_exhausted: bool = False
    stopped: bool = False


def _har_template(ctx: RunContext, operation_id: str, actor: str) -> Any:
    """The actor's latest imported request body for an operation, or None."""
    template = None
    for event in ctx.store.get_events(run_id=ctx.run_id, actor=actor, operation_id=operation_id):
        if event.get("origin") == "import":
            body = (event.get("request_redacted") or {}).get("body")
            if isinstance(body, dict):
                template = body
    return template


def _parent_of(attempt: _Attempt, created: list[CreatedObject]) -> CreatedObject | None:
    """The actor's own object to create under, from the same session when there is one; each new object gets another."""
    own = [o for o in created if o.resource == attempt.target.parent and o.creator_actor == attempt.actor]
    pool = [o for o in own if o.creator_session == attempt.session_id] or own
    return pool[attempt.k % len(pool)] if pool else None


def _created_hashes(sent: Any, reply: dict[str, Any], key: bytes) -> dict[str, str]:
    """Keyed hash per path sent; the reply's value replaces the sent one, as the server may have reformatted it."""
    shown = dict(leaves(reply))
    return {path: keyed_hash(shown.get(path, value), key) for path, value in leaves(sent) if path and "[]" not in path}


async def _attempt(ctx: RunContext, session: SessionManager, spec_ops: dict[str, Any], attempt: _Attempt,
                   state: _State) -> str:
    """Create one object; returns ok | retry | the failure reason."""
    target = attempt.target
    actor_cfg = session.inventory.actors[attempt.actor]
    tag = run_tag(ctx.run_id, attempt.actor, attempt.n)
    draft = fill_body(spec_ops[target.create_op], run_tag=tag, har_template=_har_template(ctx, target.create_op, attempt.actor))
    attempt.field_errors = pattern_errors(spec_ops[target.create_op], draft.body)
    if attempt.field_errors:
        return "request_body_pattern_error"
    tenant_values = {param: actor_cfg.tenant for param in target.tenant_path_params}
    if any(value is None for value in tenant_values.values()):
        return "needs_actor"
    parent = _parent_of(attempt, state.created) if target.parent is not None else None
    if target.parent is not None and parent is None:
        return "parent_not_created" if attempt.retried else "retry"
    parent_ids = {**parent.parent_ids, str(target.parent_param): parent.object_id} if parent is not None else {}
    sequence = session.next_build_sequence(STAGE)
    created = await session.send(stage=STAGE, operation_id=target.create_op, actor=attempt.actor, session_id=attempt.session_id,
                                 step={"sequence_id": sequence, "step_idx": 0}, path_values={**tenant_values, **parent_ids}, body=draft.body)
    if not created.allowed:
        return "actor_unavailable" if created.actor_unavailable else created.reason
    response = created.response
    if response is not None and response.gateway_verdict == "blocked" and "budget" in str(response.gateway_reason or ""):
        state.budget_exhausted = True
        return "budget_exhausted"
    if created.status is None:
        return "not_sent"
    if created.status in (400, 409):
        return "retry" if not attempt.retried else "precondition_unmet"
    if created.status in (401, 403, 404):
        return "create_denied"
    if not created.ok:
        return "server_error" if created.status >= 500 else "precondition_unmet"
    reply = created.json()
    new_id = object_id(reply, target.id_param, created.response.headers if created.response else None, sent=draft.body)
    if new_id is None:
        return "not_observable"
    shown = (locate(reply, new_id, target.id_param) or ("", reply if isinstance(reply, dict) else {}))[1]
    state.created.append(CreatedObject(
        resource=target.resource, object_id=new_id, id_param=target.id_param, create_op=target.create_op,
        producing_event_id=str(created.event_id), creator_actor=attempt.actor, creator_session=attempt.session_id,
        creator_role=actor_cfg.role, creator_tenant=actor_cfg.tenant, run_tag=tag,
        tenant_path_param=target.tenant_path_params[0] if target.tenant_path_params else None,
        created_hashes=_created_hashes(draft.body, dict(shown), ctx.run_key), reply_hashes=scalar_hashes(shown, ctx.run_key),
        parent=target.parent, parent_ids=parent_ids,
    ))
    recipe = state.recipes.setdefault(target.resource, {
        "resource": target.resource, "create_op": target.create_op, "chain": list(target.chain),
        "parent": target.parent, "parent_param": target.parent_param, "parent_params": sorted(parent_ids),
        "collection_get": target.collection_get, "item_get": target.item_get, "id_param": target.id_param,
        "tenant_path_params": list(target.tenant_path_params), "tag_path": draft.tag_path,
        "body_template": _template(draft.body, draft.tag_path), "filled_from": draft.filled_from,
        "source": "har_template" if "har" in draft.filled_from.values() else "schema", "proven_by": [],
    })
    recipe["proven_by"].append(created.event_id)
    return "ok"


def _template(body: Any, tag_path: str | None) -> Any:
    """Body with the run tag replaced by the ``{run_tag}`` placeholder."""
    if isinstance(body, dict) and tag_path in body:
        return {**body, tag_path: "{run_tag}"}
    return body


async def _plant(ctx: RunContext, session: SessionManager, targets: list[PlantTarget], spec_ops: dict[str, Any]) -> tuple[_State, dict[str, Any]]:
    """Run every planned create in deterministic order, retrying each 400/409 once after the rest."""
    state = _State()
    ready = await session.ready_check(stage=STAGE)
    session.announce(ready, ctx.progress)
    counters: dict[str, int] = {}
    queue: list[_Attempt] = []
    for target in targets:
        for actor in session.actors():
            sessions = [s for s in session.sessions(actor) if session.is_available(actor, s)]
            if not sessions:
                state.failures.setdefault(target.resource, []).append({"operation_id": target.create_op, "actor": actor, "reason": "actor_unavailable"})
                continue
            for k in range(OBJECTS_PER_ACTOR):
                counters[actor] = counters.get(actor, 0) + 1
                queue.append(_Attempt(target, actor, sessions[k % len(sessions)], counters[actor], k))
    retries: list[_Attempt] = []
    done = 0
    for phase in (queue, retries):
        for attempt in phase:
            done += 1
            ctx.progress.update(done=done, total=len(queue) + len(retries), label="creates")
            if ctx.control is not None and ctx.control.snapshot().stopped:
                state.stopped = True
                break
            if state.budget_exhausted:
                break
            outcome = await _attempt(ctx, session, spec_ops, attempt, state)
            if outcome == "retry":
                counters[attempt.actor] = counters.get(attempt.actor, 0) + 1
                retries.append(_Attempt(attempt.target, attempt.actor, attempt.session_id, counters[attempt.actor], attempt.k, retried=True))
            elif outcome != "ok":
                failure = {"operation_id": attempt.target.create_op, "actor": attempt.actor, "reason": outcome}
                if attempt.field_errors:
                    failure["field_errors"] = attempt.field_errors
                if outcome == "parent_not_created":
                    failure["parent"] = attempt.target.parent
                state.failures.setdefault(attempt.target.resource, []).append(failure)
    return state, ready


def stage_plant(ctx: RunContext) -> StageResult:
    """Create objects of every creatable type and write the plant artifacts."""
    out = artifacts_dir(ctx.run_dir, "plant")
    artifacts = Path(ctx.run_dir) / "artifacts"
    resources = read_json(artifacts / "resources.json", {})
    operations = (read_json(artifacts / "operations.json", {}) or {}).get("operations", [])
    har_ops = {e.get("operation_id") for e in ctx.store.get_events(run_id=ctx.run_id) if e.get("origin") == "import"}
    targets, skipped = select_targets(resources, operations, ctx.config.get("excluded_operations") or (), har_ops)
    session = session_for(ctx)
    spec_ops = {op.operation_id: op for op in load_spec(ctx.inputs["openapi"]).operations}
    read_only = ctx.isolation_mode == "read_only"
    state, ready = run_async(ctx, _plant(ctx, session, [] if read_only else targets, spec_ops))

    created_types = {obj.resource for obj in state.created}
    unplanted = [asdict(s) for s in skipped]
    for target in targets:
        if read_only:
            unplanted.append({"operation_id": target.create_op, "resource": target.resource, "reason": "read_only_mode"})
        elif target.resource not in created_types:
            reasons = sorted({f["reason"] for f in state.failures.get(target.resource, [])}) or ["not_attempted"]
            unplanted.append({"operation_id": target.create_op, "resource": target.resource, "reason": reasons[0],
                              "reasons": reasons})
    write_jsonl(out / "created.jsonl", [asdict(obj) for obj in state.created])
    write_json(out / "recipes.json", {"recipes": dict(sorted(state.recipes.items()))})
    write_json(out / "unplanted.json", {"unplanted": sorted(unplanted, key=lambda u: (str(u.get("resource")), u["operation_id"]))})
    report = {
        "targets": len(targets), "created_types": sorted(created_types), "created_objects": len(state.created),
        "unplanted": len(unplanted), "failures": state.failures, "ready_check": ready,
        "unverified_liveness": sorted(session.unverified_liveness),
        "budget_exhausted": state.budget_exhausted, "stopped": state.stopped,
    }
    write_json(out / "plant_report.json", report)
    if ctx.store is not None and unplanted:
        ctx.store.add_run_counters(run_id=ctx.run_id, counters={"unplanted_operations": len(unplanted)})
    return StageResult("plant", outputs={"plant": str(out)},
                       metrics={"targets": len(targets), "created_objects": len(state.created),
                                "created_types": len(created_types), "unplanted": len(unplanted),
                                "live_sessions": len(ready["live"]), "unavailable_sessions": len(ready["unavailable"]),
                                "budget_exhausted": state.budget_exhausted})
