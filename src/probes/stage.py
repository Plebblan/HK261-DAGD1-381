"""S7 deterministic probe execution.

The first implementation slice executes read-only F1/F2 checks against the
run's planted object bindings. Writes and families requiring field/state
expectations are kept as explicit deferred intents until their model inputs
are available.
"""
from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any

from src.common.runfiles import artifacts_dir, read_json, read_jsonl, write_json, write_jsonl
from src.pipeline.aio import run_async
from src.pipeline.context import RunContext, StageResult
from src.probes.templates import generate_probes
from src.session import session_for


def _session_id(session: Any, actor: str) -> str | None:
    choices = [s for s in session.sessions(actor) if session.is_available(actor, s)]
    return choices[0] if choices else None


async def _run(ctx: RunContext, session: Any, model: dict, cases: list, planted: list[dict]) -> tuple[list[dict], list[dict], Counter]:
    """Execute supported read-only cases and return registry, sequence records, and counters.

    A sequence ends at the first step whose actor turns out to have no live
    session. That request's event, and a 401 that was followed by a new login and
    a second attempt, are listed so that their answers are never judged.
    """
    registry: list[dict] = []
    sequences: list[dict] = []
    counts: Counter = Counter()
    ops = (model.get("resources") or {}).get("operations") or {}
    planted_by_resource: dict[str, list[dict]] = {}
    for obj in planted:
        planted_by_resource.setdefault(str(obj.get("resource")), []).append(obj)
        registry.append({"object_id": obj.get("object_id"), "resource": obj.get("resource"),
                         "creator_actor": obj.get("creator_actor"), "creator_session": obj.get("creator_session"),
                         "tenant": obj.get("instance_tenant"), "producing_event_id": obj.get("producing_event_id"),
                         "sequence_id": None, "origin": "plant"})
    index = {c.probe_id: i for i, c in enumerate(cases, start=1)}
    for case in cases:
        op = ops.get(case.operation_id) or {}
        method = str(op.get("method", case.method)).upper()
        if method not in {"GET", "HEAD", "OPTIONS"}:
            counts["deferred_write_probe"] += 1
            sequences.append({"sequence_id": f"s-{index[case.probe_id]}", "probe_id": case.probe_id,
                              "template": case.metadata.get("template"), "outcome": "deferred_write_probe"})
            continue
        resource = str(case.metadata.get("resource") or "")
        targets = planted_by_resource.get(resource, [])
        if case.family == "F1":
            targets = [o for o in targets if o.get("creator_actor") == case.metadata.get("owner_actor")]
        if not targets:
            counts["no_planted_object"] += 1
            sequences.append({"sequence_id": f"s-{index[case.probe_id]}", "probe_id": case.probe_id,
                              "template": case.metadata.get("template"), "outcome": "no_planted_object"})
            continue
        target = sorted(targets, key=lambda o: str(o.get("object_id")))[0]
        actor = case.actor
        sid = _session_id(session, actor) if actor != "anonymous" else None
        if actor != "anonymous" and sid is None:
            counts["actor_unavailable"] += 1
            sequences.append({"sequence_id": f"s-{index[case.probe_id]}", "probe_id": case.probe_id,
                              "template": case.metadata.get("template"), "outcome": "actor_unavailable"})
            continue
        item_param = op.get("item_param")
        if not item_param:
            counts["unsupported_route"] += 1
            continue
        tenant = target.get("creator_tenant")
        path_values = {**{p: tenant for p in op.get("tenant_path_params") or () if tenant is not None},
                       **(target.get("parent_ids") or {}), item_param: str(target["object_id"])}
        if set(op.get("path_params") or ()) - set(path_values):
            counts["unsupported_route"] += 1
            continue
        sequence_id = f"s-{index[case.probe_id]}"
        step_ids: list[str | None] = []
        unavailable_events: list[str] = []
        # F1 begins with the owner's legitimate baseline. F2 has no owner
        # object semantics in this slice; its attack alone remains a candidate.
        steps = []
        if case.family == "F1":
            owner = str(case.metadata["owner_actor"])
            owner_sid = _session_id(session, owner)
            if owner_sid is None:
                counts["owner_unavailable"] += 1
                continue
            steps.append((owner, owner_sid, "baseline", path_values, True))
        steps.append((actor, sid, "attack", path_values, True))
        outcome = "sent"
        for step_idx, (step_actor, step_sid, role, values, valid) in enumerate(steps):
            result = await session.send(stage="probe", operation_id=case.operation_id, actor=step_actor,
                session_id=step_sid, path_values=values,
                step={"sequence_id": sequence_id, "step_idx": step_idx, "step_role": role,
                      "probe_template": str(case.metadata.get("template")), "valid_request": valid,
                      "model_version": str(model.get("model_version"))})
            step_ids.append(result.event_id)
            if result.unjudged_event:
                unavailable_events.append(result.unjudged_event)
            if result.actor_unavailable:
                outcome = "actor_unavailable"
                if result.event_id:
                    unavailable_events.append(result.event_id)
                break
            if not result.allowed:
                counts["refused_by_send_policy"] += 1
                outcome = "refused_by_send_policy"
                break
            if role == "baseline" and not result.ok:
                counts["baseline_failed"] += 1
                outcome = "baseline_failed"
                break
        counts[outcome] += 1
        sequences.append({"sequence_id": sequence_id, "probe_id": case.probe_id,
                          "template": case.metadata.get("template"), "family_hypothesis": case.family,
                          "operation_id": case.operation_id, "resource": resource, "object_id": target.get("object_id"),
                          "step_event_ids": step_ids, "outcome": outcome,
                          "actor_unavailable_events": unavailable_events,
                          "lint": {"expectation_missing": False}})
    return registry, sequences, counts


def stage_probe(ctx: RunContext) -> StageResult:
    """Run the supported deterministic probe slice and persist its records."""
    artifacts = Path(ctx.run_dir) / "artifacts"
    model = read_json(artifacts / "model" / "model_v1.json", None)
    if model is None:
        out = artifacts_dir(ctx.run_dir, "probe")
        write_json(out / "probe_report.json", {"reason": "no_model", "intents_enumerated": 0})
        return StageResult("probe", status="skipped", metrics={"reason": "no_model"})
    inventory = session_for(ctx)
    ready = run_async(ctx, inventory.ready_check(stage="probe"))
    inventory.announce(ready, ctx.progress)
    cases = generate_probes(model=model, families=("F1", "F2"))
    planted = read_jsonl(artifacts / "infer" / "planted.jsonl")
    registry, sequences, counts = run_async(ctx, _run(ctx, inventory, model, cases, planted))
    out = artifacts_dir(ctx.run_dir, "probe")
    write_jsonl(out / "registry.jsonl", registry)
    write_jsonl(out / "sequences.jsonl", sequences)
    report = {"intents_enumerated": len(cases), "planned": len(cases), "sent": counts.get("sent", 0),
              "outcomes": dict(sorted(counts.items())), "ready_check": ready,
              "coverage": {"implemented": ["F1.read", "F2.read"], "deferred": ["F1.write", "F2.write", "F3", "F4", "F5"]}}
    write_json(out / "probe_report.json", report)
    return StageResult("probe", outputs={"probe": str(out)}, metrics={"intents": len(cases), **dict(counts)})
