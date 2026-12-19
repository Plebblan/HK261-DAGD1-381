"""Finding records (finding.schema.json 1.x) from a judged attack step."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from src.common.hashing import sha256_hex
from src.oracle.family_classification import FamilyDecision
from src.oracle.effect import E1Result
from src.oracle.verdict import Expectation, Verdict
from src.store import contracts
from src.store.contracts import CONTRACT_VERSIONS


@dataclass(frozen=True)
class StepEvents:
    """Stored events of one judged sequence."""

    attack: Mapping[str, Any]
    baseline: Mapping[str, Any] | None
    nonexistent: Mapping[str, Any] | None
    origin_event_id: str | None               # event whose response exposed the target id


@dataclass(frozen=True)
class RunFacts:
    """Run-level fields every Finding repeats."""

    run_id: str
    seed: str
    model_version: str
    isolation_mode: str


def _fingerprint(family: str, decision: FamilyDecision, operation_id: str) -> str:
    """Advisory grouping key: family, operation, actor context and type."""
    return "fp-" + sha256_hex(f"{family}|{operation_id}|{decision.context}|{decision.resource}".encode("utf-8"))[:24]


def _evidence_family(family: str, decision: FamilyDecision, events: StepEvents, actor_info: Mapping[str, Any]) -> dict[str, Any]:
    """The family's evidence block (families.yaml evidence_required)."""
    if family == "F2":
        cell = decision.cell
        return {"role_matrix_cell": {"actor_context": {"role": actor_info.get("role"), "tenant": actor_info.get("tenant"), "key": decision.context},
                                     "operation_id": events.attack.get("operation_id"),
                                     "value": cell.get("value"), "source": cell.get("source"), "status": cell.get("status")},
                "before_after_state": "n/a"}
    return {"owner_baseline_response": events.baseline["event_id"] if events.baseline else None,
            "test_actor_response": events.attack["event_id"],
            "object_id_origin": events.origin_event_id,
            "nonexistent_id_response": events.nonexistent["event_id"] if events.nonexistent else None}


def build_findings(*, facts: RunFacts, decision: FamilyDecision, expectation: Expectation, verdict: Verdict, e1: E1Result,
                   events: StepEvents, model: Mapping[str, Any], expectation_missing: bool) -> list[dict[str, Any]]:
    """The primary Finding and its secondaries, linked both ways and each schema-valid.

    A secondary carries its primary's verdict and review reason, because the schema
    requires a verdict on every record; only primaries count toward detection metrics.
    """
    attack = events.attack
    family = str(decision.family)
    actor = str(attack.get("actor"))
    actor_info = (model.get("actors") or {}).get(actor) or {}
    primary_id = contracts.finding_id(facts.run_id, attack["event_id"], "primary", None)
    secondary_ids = {name: contracts.finding_id(facts.run_id, attack["event_id"], "secondary", name) for name in verdict.secondaries}
    base = {
        "schema": "finding", "schema_version": CONTRACT_VERSIONS["finding"],
        "run_id": facts.run_id, "sequence_id": attack["sequence_id"], "event_id": attack["event_id"],
        "action_id": attack.get("action_id") or f"{attack['sequence_id']}:{attack.get('step_idx')}",
        "timestamp": attack["ts"], "seed": facts.seed,
        "family": family, "subtype": None, "secondary_families": [],
        "provisional": decision.provisional, "tenant_unknown": decision.tenant_unknown,
        "expectation": expectation.as_dict(), "expectation_missing": expectation_missing,
        "evidence_level": "E1" if e1.found else "E0",
        "target": {"operation_id": attack.get("operation_id"), "method": attack.get("method") or "GET",
                   "route_template": attack.get("route_template") or attack.get("path") or "/",
                   "resource_type": decision.resource, "test_actor": actor, "test_actor_kind": "inventory",
                   "test_actor_context": {"role": actor_info.get("role"), "tenant": actor_info.get("tenant")},
                   "reference_actor": events.baseline.get("actor") if events.baseline else None,
                   "object_ref": decision.object_id, "field": None, "attempted_edge": None},
        "fingerprint": _fingerprint(family, decision, str(attack.get("operation_id"))),
        "model_version": facts.model_version,
        "probe_template": attack.get("probe_template") or "F1.non_owner_same_tenant",
        "isolation_mode": facts.isolation_mode, "gateway_verdict": "forwarded",
        "contracts_version": CONTRACT_VERSIONS["bundle"],
        "evidence_common": {"request_event": attack["event_id"], "body_diff": e1.diff or None, "before_after_state": "n/a"},
        "evidence_family": _evidence_family(family, decision, events, actor_info),
    }
    primary = {**base, "finding_id": primary_id, "finding_class": "primary", "secondary_class": None,
               "primary_finding_id": None, "linked_secondary_findings": sorted(secondary_ids.values()),
               "verdict": verdict.verdict, "review_reason": verdict.review_reason}
    records = [primary]
    for name, finding_id in sorted(secondary_ids.items()):
        records.append({**base, "finding_id": finding_id, "finding_class": "secondary", "secondary_class": name,
                        "primary_finding_id": primary_id, "linked_secondary_findings": [],
                        "verdict": verdict.verdict, "review_reason": verdict.review_reason})
    for record in records:
        contracts.validate("finding", record)
    return records
