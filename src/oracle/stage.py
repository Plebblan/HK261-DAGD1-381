"""S8 oracle stage (F1 slice): judge every recorded attack step and store its Findings.

Traffic-free. Reads the run's stored events, ``model_v1``, the volatile masks
and the probe stage's ``registry.jsonl`` / ``sequences.jsonl`` (both
optional), and writes Findings through the store plus
``artifacts/oracle/oracle_report.json``. Build-phase sequences (``b-*``) are
never judged. A step is left unjudged, with its reason counted, when its
sequence's prefix or baseline failed, it was not forwarded, its actor had no
live session, it is not a valid request, it was planned from another model
version, or its family is deferred.
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any, Iterable, Mapping

from src.common.hashing import keyed_hash
from src.common.runfiles import artifacts_dir, read_json, read_jsonl, write_json
from src.oracle import family_classification
from src.oracle.build import RunFacts, StepEvents, build_findings
from src.oracle.effect import E1Result, evaluate
from src.oracle.verdict import expectation_for, judge
from src.pipeline.context import RunContext, StageResult
from src.session.manager import leaves

BUILD_PREFIX = "b-"          # sequence-id prefix of build-phase events
ORACLE_TYPE = "differential_authorization"


def _ok(event: Mapping[str, Any] | None) -> bool:
    """True for a forwarded event with a 2xx status."""
    status = (event or {}).get("status")
    return isinstance(status, int) and 200 <= status < 300


def _sequences(events: Iterable[Mapping[str, Any]]) -> dict[str, list[Mapping[str, Any]]]:
    """Probe-phase events grouped by sequence, in step order; a throttled attempt that was sent again is left out."""
    grouped: dict[str, list[Mapping[str, Any]]] = {}
    for event in events:
        sequence = event.get("sequence_id")
        if not sequence or str(sequence).startswith(BUILD_PREFIX) or event.get("step_role") is None:
            continue
        if (event.get("metadata") or {}).get("resent_as"):
            continue
        grouped.setdefault(str(sequence), []).append(event)
    for steps in grouped.values():
        steps.sort(key=lambda e: (e.get("step_idx") is None, e.get("step_idx") or 0))
    return grouped


def _public_keys(model: Mapping[str, Any], resource: str | None) -> set[str]:
    """Every key of the type's public projection, over all its list reads."""
    binding = ((model.get("access_policy") or {}).get("object_bindings") or {}).get(resource) or {}
    return {key for keys in (binding.get("public_projection") or {}).values() for key in keys}


def _registries(rows: Iterable[Mapping[str, Any]]) -> dict[str, dict[str, Mapping[str, Any]]]:
    """Registry rows by resource type, then object id: two types may use the same id."""
    by_type: dict[str, dict[str, Mapping[str, Any]]] = {}
    for row in rows:
        if row.get("object_id") is not None:
            by_type.setdefault(str(row.get("resource")), {})[str(row["object_id"])] = row
    return by_type


class _Others:
    """Whether a leaf value of the target also belongs to another object of its type."""

    def __init__(self, baselines: Mapping[str, list[tuple[str, Any]]], planted: list[Mapping[str, Any]], run_key: bytes) -> None:
        self.baselines = baselines            # resource -> (object id, baseline body) of every judged sequence
        self.planted = planted
        self.run_key = run_key

    def check(self, resource: str | None, object_id: str | None):
        """Predicate ``(path, value) -> shared`` for one target object."""
        others = [body for oid, body in self.baselines.get(resource or "", []) if oid != object_id]
        values: dict[str, set[str]] = {}
        for body in others:
            for path, value in leaves(body):
                values.setdefault(path, set()).add(repr(value))
        hashes = [o.get("leaf_hashes") or {} for o in self.planted if o.get("resource") == resource and o.get("object_id") != object_id]

        def shared(path: str, value: Any) -> bool:
            if repr(value) in values.get(path, set()):
                return True
            if self.run_key and "." not in path and "[" not in path:
                digest = keyed_hash(value, self.run_key)
                return any(h.get(path) == digest for h in hashes)
            return False

        return shared


def stage_oracle(ctx: RunContext) -> StageResult:
    """Judge the run's attack steps against ``model_v1`` and store the Findings."""
    artifacts = Path(ctx.run_dir) / "artifacts"
    out = artifacts_dir(ctx.run_dir, "oracle")
    model = read_json(artifacts / "model" / "model_v1.json", None)
    if model is None:
        write_json(out / "oracle_report.json", {"judged": 0, "reason": "no_model"})
        return StageResult("oracle", status="skipped", metrics={"reason": "no_model"})
    masks = (read_json(artifacts / "infer" / "volatile_masks.json", {}) or {}).get("masks") or {}
    registries = _registries(read_jsonl(artifacts / "probe" / "registry.jsonl"))
    plans = {str(s["sequence_id"]): s for s in read_jsonl(artifacts / "probe" / "sequences.jsonl") if s.get("sequence_id")}
    planted = read_jsonl(artifacts / "infer" / "planted.jsonl")
    types = (model.get("resources") or {}).get("types") or {}
    records = (model.get("resources") or {}).get("operations") or {}
    overrides = (model.get("access_policy") or {}).get("safe_status_overrides") or {}
    facts = RunFacts(run_id=ctx.run_id, seed=ctx.seed_id or "unlabeled", model_version=str(model.get("model_version")),
                     isolation_mode=ctx.isolation_mode)

    sequences = _sequences(ctx.store.get_events(run_id=ctx.run_id))
    baselines: dict[str, list[tuple[str, Any]]] = {}
    staged: list[tuple[str, Mapping[str, Any], dict[str, Any], family_classification.FamilyDecision]] = []
    unjudged: Counter[str] = Counter()
    for sequence_id in sorted(sequences):
        steps = sequences[sequence_id]
        plan = plans.get(sequence_id) or {}
        unavailable = frozenset(plan.get("actor_unavailable_events") or ())
        by_role: dict[str, list[Mapping[str, Any]]] = {}
        for event in steps:
            if event["event_id"] in unavailable and event["step_role"] != "attack":
                continue
            by_role.setdefault(str(event["step_role"]), []).append(event)
        for attack in by_role.get("attack", []):
            baseline = (by_role.get("baseline") or [None])[0]
            if any(not _ok(p) for p in by_role.get("prefix", [])):
                unjudged["prefix_failed"] += 1
                continue
            if not _ok(baseline):
                unjudged["baseline_failed"] += 1
                continue
            if attack.get("gateway_verdict") != "forwarded" or attack.get("status") is None:
                unjudged["not_forwarded"] += 1
                continue
            if attack["event_id"] in unavailable:
                unjudged["actor_unavailable"] += 1
                continue
            if attack.get("valid_request") is False:
                unjudged["invalid_request"] += 1
                continue
            if attack.get("model_version") not in (None, facts.model_version):
                unjudged["model_version_mismatch"] += 1
                continue
            operation_type = (records.get(str(attack.get("operation_id"))) or {}).get("type")
            registry = registries.get(str(plan.get("resource") or operation_type), {})
            context = {"attack": {**attack, "object_id": plan.get("object_id")}, "registry": registry}
            decision = family_classification.classify(context, model)
            if decision.family is None:
                unjudged[decision.deferred or "deferred"] += 1
                continue
            if decision.resource is None:
                decision = family_classification.FamilyDecision(**{**decision.__dict__, "resource": operation_type})
            baselines.setdefault(decision.resource or "", []).append((decision.object_id, baseline.get("response_redacted")))
            staged.append((sequence_id, attack, {"plan": plan, "by_role": by_role, "baseline": baseline,
                                                 "target": registry.get(decision.object_id or "") or {}}, decision))

    others = _Others(baselines, planted, ctx.run_key)
    verdicts: Counter[str] = Counter()
    secondaries: Counter[str] = Counter()
    missing = 0
    for n, (sequence_id, attack, parts, decision) in enumerate(staged, start=1):
        ctx.progress.update(done=n, total=len(staged), label="attack steps")
        plan, by_role, baseline, target = parts["plan"], parts["by_role"], parts["baseline"], parts["target"]
        operation_id = str(attack.get("operation_id"))
        mask = masks.get(operation_id) or {}
        nonexistent = (by_role.get("nonexistent_id") or [None])[0]
        e1 = E1Result(False)
        if decision.family == "F1":
            e1 = evaluate(baseline_body=baseline.get("response_redacted"), response_body=attack.get("response_redacted"),
                          masked_paths=mask.get("masked_paths") or (), public_keys=_public_keys(model, decision.resource),
                          enum_fields=(types.get(decision.resource) or {}).get("enum_fields") or (),
                          run_tag=plan.get("run_tag") or target.get("run_tag"),
                          object_id=decision.object_id, shared_with_others=others.check(decision.resource, decision.object_id))
        expectation = expectation_for(decision, model)
        verdict = judge(decision=decision, expectation=expectation, status=int(attack["status"]), e1=e1,
                        actor=str(attack.get("actor")),
                        nonexistent_status=(nonexistent or {}).get("status"),
                        baseline_unstable=bool(mask.get("baseline_unstable")), safe_overrides=overrides.get(operation_id) or ())
        expectation_missing = bool((plan.get("lint") or {}).get("expectation_missing"))
        missing += expectation_missing
        origin = target.get("producing_event_id") or (by_role.get("prefix") or [{}])[-1].get("event_id")
        findings = build_findings(facts=facts, decision=decision, expectation=expectation, verdict=verdict, e1=e1,
                                  events=StepEvents(attack, baseline, nonexistent, origin), model=model,
                                  expectation_missing=expectation_missing)
        for finding in findings:
            ctx.store.put_finding(finding)
        verdicts[f"{decision.family}:{verdict.verdict}"] += 1
        secondaries.update(verdict.secondaries)
    if unjudged["actor_unavailable"] and ctx.store is not None:
        ctx.store.add_run_counters(run_id=ctx.run_id, counters={"actor_unavailable": unjudged["actor_unavailable"]})
    if missing and ctx.store is not None:
        ctx.store.add_run_counters(run_id=ctx.run_id, counters={f"expectation_missing_by_oracle.{ORACLE_TYPE}": missing})
    report = {"judged": len(staged), "verdicts": dict(sorted(verdicts.items())), "secondaries": dict(sorted(secondaries.items())),
              "unjudged": dict(sorted(unjudged.items())), "sequences": len(sequences), "model_version": facts.model_version}
    write_json(out / "oracle_report.json", report)
    return StageResult("oracle", outputs={"oracle": str(out)},
                       metrics={"judged": len(staged), "violations": sum(v for k, v in verdicts.items() if k.endswith(":violation")),
                                "needs_review": sum(v for k, v in verdicts.items() if k.endswith(":needs_review")),
                                "unjudged": sum(unjudged.values())})
