"""S4 plant stage: create objects whose creator is known, and record how to create more.

For every creatable type, each live actor creates two objects (spread over
its sessions) with a run-tagged body. An object counts as planted only when
the creator's list read finds its id. Writes ``artifacts/plant/``:
``planted.jsonl`` (binding observations), ``recipes.json``,
``unplanted.json``, ``resource_feedback.jsonl`` and ``plant_report.json``.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from src.common.hashing import keyed_hash
from src.common.redaction import redact_payload
from src.common.runfiles import artifacts_dir, read_json, write_json, write_jsonl
from src.pipeline.aio import run_async
from src.pipeline.context import RunContext, StageResult
from src.planting.targets import PlantTarget, find_entry, list_entries, object_id, owner_field, select_targets, tenant_field
from src.session import SessionManager, session_for
from src.spec.analyzer.domain_map import (
    SimilarityRanker,
    add_runtime_api,
    get_pipeline_domain_ranker,
    load_registry,
    write_registry,
)
from src.spec.loader import load_spec
from src.synth.body import fill_body, pattern_errors, run_tag
from src.synth.domain_map import link_request_body

OBJECTS_PER_ACTOR = 2          # objects each actor creates per type
STAGE = "plant"                # send-policy stage name


@dataclass(frozen=True)
class BindingObservation:
    """One planted object: who created it and what its readback showed."""

    resource: str
    object_id: str
    create_op: str
    producing_event_id: str
    creator_actor: str
    creator_session: str
    creator_role: str | None
    creator_tenant: str | None
    run_tag: str
    owner_field: str | None                    # key whose value equals a creator identifier
    owner_value_hash: str | None               # keyed hash of that value
    tenant_field: str | None                   # key carrying the instance's tenant
    tenant_path_param: str | None              # create-path parameter that carried the tenant
    instance_tenant: str | None                # tenant the instance carries, if any
    entry_keys: tuple[str, ...]                # keys of the creator's list entry
    leaf_hashes: dict[str, str]                # top-level scalar key -> keyed hash, for the owner-constancy rule
    readback_event_ids: tuple[str, ...]


@dataclass
class _Attempt:
    """Plan of one create, possibly retried once after the other targets."""

    target: PlantTarget
    actor: str
    session_id: str
    n: int                                     # per-actor object counter for the run tag
    retried: bool = False
    field_errors: dict[str, str] = field(default_factory=dict)


@dataclass
class _State:
    """What the stage has learned so far."""

    planted: list[BindingObservation] = field(default_factory=list)
    recipes: dict[str, dict[str, Any]] = field(default_factory=dict)
    failures: dict[str, list[dict[str, Any]]] = field(default_factory=dict)   # resource -> failed attempts
    feedback: list[dict[str, Any]] = field(default_factory=list)
    runtime_responses: list[dict[str, Any]] = field(default_factory=list)
    domain_ranker: SimilarityRanker = field(default_factory=get_pipeline_domain_ranker)
    domain_map_path: Path | None = None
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


def _scalar_hashes(obj: dict[str, Any], key: bytes) -> dict[str, str]:
    """Keyed hash of every top-level scalar value of an object."""
    return {str(k): keyed_hash(v, key) for k, v in sorted(obj.items(), key=lambda kv: str(kv[0]))
            if isinstance(v, (str, int, float)) and not isinstance(v, bool)}


def _record_runtime_api(
    state: _State,
    registry: dict[str, Any],
    operation: Any,
    actor: str,
    request_body: Any,
    response_body: Any,
    status: int | None,
) -> None:
    """Update the run map from one successful, redacted request/response."""
    if status is None or not 200 <= status < 300:
        return
    redacted_response = redact_payload(response_body)
    state.runtime_responses.append({
        "origin": "system", "actor": actor, "operation_id": operation.operation_id,
        "status": status, "response_redacted": redacted_response,
    })
    add_runtime_api(
        registry, operation, request_body=redact_payload(request_body),
        response_body=redacted_response, ranker=state.domain_ranker,
    )
    if state.domain_map_path is not None:
        write_registry(state.domain_map_path, registry)


async def _attempt(ctx: RunContext, session: SessionManager, spec_ops: dict[str, Any], attempt: _Attempt,
                   state: _State, domain_registry: dict[str, Any], imported_events: list[dict[str, Any]],
                   api_operation_ids: dict[str, str]) -> str:
    """Create one object and read it back; returns ok | retry | the failure reason."""
    target = attempt.target
    actor_cfg = session.inventory.actors[attempt.actor]
    tag = run_tag(ctx.run_id, attempt.actor, attempt.n)
    draft = fill_body(spec_ops[target.create_op], run_tag=tag, har_template=_har_template(ctx, target.create_op, attempt.actor))
    draft = link_request_body(
        draft, spec_ops[target.create_op], actor=attempt.actor, registry=domain_registry,
        events=[*imported_events, *state.runtime_responses], api_operation_ids=api_operation_ids,
    )
    attempt.field_errors = pattern_errors(spec_ops[target.create_op], draft.body)
    if attempt.field_errors:
        return "request_body_pattern_error"
    tenant_values = {param: actor_cfg.tenant for param in target.tenant_path_params}
    if any(value is None for value in tenant_values.values()):
        return "needs_actor"
    sequence = session.next_build_sequence(STAGE)
    created = await session.send(stage=STAGE, operation_id=target.create_op, actor=attempt.actor, session_id=attempt.session_id,
                                 step={"sequence_id": sequence, "step_idx": 0}, path_values=tenant_values, body=draft.body)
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
    body = created.json()
    _record_runtime_api(
        state, domain_registry, spec_ops[target.create_op], attempt.actor, draft.body, body, created.status,
    )
    new_id = object_id(body, target.id_param, response.headers if response else None)
    readback = await session.send(stage=STAGE, operation_id=target.collection_get, actor=attempt.actor, session_id=attempt.session_id,
                                  step={"sequence_id": sequence, "step_idx": 1}, path_values=tenant_values)
    readback_body = readback.json() if readback.ok else None
    if readback.ok:
        _record_runtime_api(
            state, domain_registry, spec_ops[target.collection_get], attempt.actor, None,
            readback_body, readback.status,
        )
    entry = find_entry(list_entries(readback_body), new_id, target.id_param) if new_id and readback.ok else None
    if entry is None:
        return "not_observable"
    obj = dict(body.get("data")) if isinstance(body, dict) and isinstance(body.get("data"), dict) else (dict(body) if isinstance(body, dict) else {})
    obj.update(entry)
    owner = owner_field(obj, actor_cfg.identifiers)
    tenant_key, tenant_value = tenant_field(obj, actor_cfg.tenant)
    tenant_param = target.tenant_path_params[0] if target.tenant_path_params else None
    if tenant_value is None and tenant_param:
        tenant_value = actor_cfg.tenant
    state.planted.append(BindingObservation(
        resource=target.resource, object_id=new_id, create_op=target.create_op, producing_event_id=created.event_id,
        creator_actor=attempt.actor, creator_session=attempt.session_id, creator_role=actor_cfg.role,
        creator_tenant=actor_cfg.tenant, run_tag=tag, owner_field=owner,
        owner_value_hash=keyed_hash(obj[owner], ctx.run_key) if owner else None,
        tenant_field=tenant_key, tenant_path_param=tenant_param, instance_tenant=tenant_value,
        entry_keys=tuple(sorted(str(k) for k in entry)), leaf_hashes=_scalar_hashes(obj, ctx.run_key),
        readback_event_ids=(readback.event_id,),
    ))
    recipe = state.recipes.setdefault(target.resource, {
        "resource": target.resource, "create_op": target.create_op, "chain": list(target.chain),
        "collection_get": target.collection_get, "item_get": target.item_get, "id_param": target.id_param,
        "tenant_path_params": list(target.tenant_path_params), "tag_path": draft.tag_path,
        "body_template": _template(draft.body, draft.tag_path), "filled_from": draft.filled_from,
        "source": "har_template" if "har" in draft.filled_from.values() else "schema", "proven_by": [],
    })
    recipe["proven_by"].append(created.event_id)
    if not any(f["resource"] == target.resource for f in state.feedback):
        state.feedback.append({"resource": target.resource, "fact": "snapshot_pair_confirmed",
                               "collection_get": target.collection_get, "evidence": [created.event_id, readback.event_id]})
    return "ok"


def _template(body: Any, tag_path: str | None) -> Any:
    """Body with the run tag replaced by the ``{run_tag}`` placeholder."""
    if isinstance(body, dict) and tag_path in body:
        return {**body, tag_path: "{run_tag}"}
    return body


async def _plant(ctx: RunContext, session: SessionManager, targets: list[PlantTarget], spec_ops: dict[str, Any],
                 domain_registry: dict[str, Any], imported_events: list[dict[str, Any]],
                 api_operation_ids: dict[str, str]) -> tuple[_State, dict[str, Any]]:
    """Run every planned create in deterministic order, retrying each 400/409 once after the rest."""
    state = _State(domain_map_path=Path(ctx.run_dir) / "artifacts" / "domain-map.yaml")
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
                queue.append(_Attempt(target, actor, sessions[k % len(sessions)], counters[actor]))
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
            outcome = await _attempt(
                ctx, session, spec_ops, attempt, state, domain_registry, imported_events, api_operation_ids,
            )
            if outcome == "retry":
                counters[attempt.actor] = counters.get(attempt.actor, 0) + 1
                retries.append(_Attempt(attempt.target, attempt.actor, attempt.session_id, counters[attempt.actor], retried=True))
            elif outcome != "ok":
                failure = {"operation_id": attempt.target.create_op, "actor": attempt.actor, "reason": outcome}
                if attempt.field_errors:
                    failure["field_errors"] = attempt.field_errors
                state.failures.setdefault(attempt.target.resource, []).append(failure)
    return state, ready


def stage_plant(ctx: RunContext) -> StageResult:
    """Plant objects of every creatable type and write the plant artifacts."""
    out = artifacts_dir(ctx.run_dir, "plant")
    artifacts = Path(ctx.run_dir) / "artifacts"
    resources = read_json(artifacts / "resources.json", {})
    operations = (read_json(artifacts / "operations.json", {}) or {}).get("operations", [])
    har_ops = {e.get("operation_id") for e in ctx.store.get_events(run_id=ctx.run_id) if e.get("origin") == "import"}
    targets, skipped = select_targets(resources, operations, ctx.config.get("excluded_operations") or (), har_ops)
    session = session_for(ctx)
    operations_spec = load_spec(ctx.inputs["openapi"]).operations
    spec_ops = {op.operation_id: op for op in operations_spec}
    domain_map_path = artifacts / "domain-map.yaml"
    domain_registry = load_registry(
        domain_map_path if domain_map_path.is_file()
        else ctx.config.get("domain_map_registry") or "docs/api-domain-map.yaml"
    )
    imported_events = [
        dict(event) for event in ctx.store.get_events(run_id=ctx.run_id)
        if event.get("origin") == "import"
    ]
    api_operation_ids = {
        f"{op.method.upper()} {op.route_template}": op.operation_id for op in operations_spec
    }
    state, ready = run_async(ctx, _plant(
        ctx, session, targets, spec_ops, domain_registry, imported_events, api_operation_ids,
    ))

    planted_types = {obs.resource for obs in state.planted}
    unplanted = [asdict(s) for s in skipped]
    for target in targets:
        if target.resource not in planted_types:
            reasons = sorted({f["reason"] for f in state.failures.get(target.resource, [])}) or ["not_attempted"]
            unplanted.append({"operation_id": target.create_op, "resource": target.resource, "reason": reasons[0],
                              "reasons": reasons})
    write_jsonl(out / "planted.jsonl", [asdict(obs) for obs in state.planted])
    write_json(out / "recipes.json", {"recipes": dict(sorted(state.recipes.items()))})
    write_json(out / "unplanted.json", {"unplanted": sorted(unplanted, key=lambda u: (str(u.get("resource")), u["operation_id"]))})
    write_jsonl(out / "resource_feedback.jsonl", state.feedback)
    report = {
        "targets": len(targets), "planted_types": sorted(planted_types), "planted_objects": len(state.planted),
        "unplanted": len(unplanted), "failures": state.failures, "ready_check": ready,
        "unverified_liveness": sorted(session.unverified_liveness),
        "budget_exhausted": state.budget_exhausted, "stopped": state.stopped,
    }
    write_json(out / "plant_report.json", report)
    if ctx.store is not None and unplanted:
        ctx.store.add_run_counters(run_id=ctx.run_id, counters={"unplanted_operations": len(unplanted)})
    return StageResult("plant", outputs={"plant": str(out)},
                       metrics={"targets": len(targets), "planted_objects": len(state.planted),
                                "planted_types": len(planted_types), "unplanted": len(unplanted),
                                "live_sessions": len(ready["live"]), "unavailable_sessions": len(ready["unavailable"]),
                                "budget_exhausted": state.budget_exhausted})
