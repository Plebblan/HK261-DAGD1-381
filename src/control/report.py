"""S9 report stage: run summary, replay files and the review queue. Writes files only.

Outputs:
- ``artifacts/report/summary.json``: primary Findings by family and verdict,
  secondary Findings by class, refusals and unjudged steps by reason,
  unplanted operations, operations the infer stage held back and why, actors whose liveness was not verified, and why each
  unavailable session was unavailable in S4 and S5;
- ``exports/replay/<finding_id>.http``: for every ``violation`` or
  ``needs_review`` primary Finding, the recorded requests of its sequence in
  step order, with credentials as ``{{<actor>_token}}`` placeholders;
- ``artifacts/report/review_queue.json``: one entry per ``needs_review``
  primary Finding.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path
from typing import Any, Iterable, Mapping

from src.common.redaction import redact_log_text, redact_payload
from src.common.runfiles import artifacts_dir, read_json, write_json
from src.control.review_queue import write_review_queue
from src.pipeline.context import RunContext, StageResult

# Header names whose value is a credential, written as a placeholder in replays.
CREDENTIAL_HEADER = re.compile(r"(?i)^(authorization|cookie|proxy-authorization|x-api-key|api-key|x-auth-token|x-access-token)$|token|session|secret")
SKIPPED_HEADERS = frozenset({"content-length", "host", "connection", "accept-encoding", "user-agent"})
REPLAY_ROLES = ("prefix", "baseline", "attack", "nonexistent_id")   # roles a replay repeats, in this order of preference


def _placeholder(actor: str | None) -> str:
    """Credential placeholder of an actor."""
    return "{{" + f"{actor or 'anonymous'}_token" + "}}"


def replay_text(events: Iterable[Mapping[str, Any]]) -> str:
    """``.http`` text of a sequence's recorded requests, credentials as placeholders."""
    blocks = []
    for event in events:
        request = event.get("request_redacted") or {}
        query = f"?{event['query']}" if event.get("query") else ""
        lines = [f"### {event.get('step_role')} as {event.get('actor') or 'anonymous'} ({event.get('sequence_id')}:{event.get('step_idx')}, event {event.get('event_id')})",
                 f"{event.get('method')} {{{{base_url}}}}{event.get('path')}{query}"]
        for name, value in sorted((request.get("headers") or {}).items()):
            if name.lower() in SKIPPED_HEADERS:
                continue
            if CREDENTIAL_HEADER.search(name):
                value = f"Bearer {_placeholder(event.get('actor'))}" if name.lower() == "authorization" else _placeholder(event.get("actor"))
            else:
                value = redact_log_text(str(value))
            lines.append(f"{name}: {value}")
        body = request.get("body")
        if body is not None:
            text = json.dumps(redact_payload(body), ensure_ascii=False, indent=2, sort_keys=True) if not isinstance(body, str) else body
            lines.extend(["", redact_log_text(text)])
        blocks.append("\n".join(lines))
    return "\n\n".join(blocks) + "\n"


def _review_entry(n: int, finding: Mapping[str, Any]) -> dict[str, Any]:
    """Review-queue entry of one needs_review Finding."""
    evidence = [e for e in (finding["evidence_family"].get("owner_baseline_response"), finding["event_id"],
                            finding["evidence_family"].get("nonexistent_id_response")) if e]
    target = finding["target"]
    return {"entry_id": f"rq-finding-{n}", "kind": "finding", "key": finding["finding_id"],
            "element": f"{finding['family']}.{target.get('operation_id')}.{target.get('test_actor')}",
            "evidence": evidence,
            "proposed": {"verdict": finding["verdict"], "review_reason": finding["review_reason"],
                         "expectation": finding["expectation"], "fingerprint": finding["fingerprint"]},
            "decision": None, "decided_by": None, "decided_at": None}


def stage_report(ctx: RunContext) -> StageResult:
    """Write the run summary, the replay files and the review queue."""
    artifacts = Path(ctx.run_dir) / "artifacts"
    out = artifacts_dir(ctx.run_dir, "report")
    replay_dir = Path(ctx.run_dir) / "exports" / "replay"
    findings = ctx.store.list_findings(run_id=ctx.run_id)
    primaries = [f for f in findings if f["finding_class"] == "primary"]
    events_by_sequence: dict[str, list[dict[str, Any]]] = {}
    for event in ctx.store.get_events(run_id=ctx.run_id):
        if event.get("sequence_id") and event.get("step_role") in REPLAY_ROLES:
            events_by_sequence.setdefault(str(event["sequence_id"]), []).append(event)

    replays = 0
    queue: list[dict[str, Any]] = []
    for n, finding in enumerate(sorted(primaries, key=lambda f: f["finding_id"]), start=1):
        ctx.progress.update(done=n, total=len(primaries), label="findings")
        if finding["verdict"] not in ("violation", "needs_review"):
            continue
        steps = sorted(events_by_sequence.get(finding["sequence_id"], []), key=lambda e: e.get("step_idx") or 0)
        if steps:
            replay_dir.mkdir(parents=True, exist_ok=True)
            (replay_dir / f"{finding['finding_id']}.http").write_text(replay_text(steps), encoding="utf-8")
            replays += 1
        if finding["verdict"] == "needs_review":
            queue.append(_review_entry(len(queue) + 1, finding))

    plant = read_json(artifacts / "plant" / "plant_report.json", {}) or {}
    probe = read_json(artifacts / "probe" / "probe_report.json", {}) or {}
    oracle = read_json(artifacts / "oracle" / "oracle_report.json", {}) or {}
    infer = read_json(artifacts / "infer" / "infer_report.json", {}) or {}
    unavailable = {f"{stage}:{key}": reason for stage, report in (("plant", plant), ("infer", infer))
                   for key, reason in sorted(((report.get("ready_check") or {}).get("reasons") or {}).items())}
    unplanted = [u for stage in ("plant", "infer") for u in (read_json(artifacts / stage / "unplanted.json", {}) or {}).get("unplanted") or []]
    refusals: Counter[str] = Counter()
    for failures in (plant.get("failures") or {}).values():
        refusals.update(f"plant:{f.get('reason')}" for f in failures)
    for reason, count in (probe.get("refusals") or {}).items():
        refusals[f"probe:{reason}"] += int(count)
    summary = {
        "run_id": ctx.run_id,
        "findings": dict(sorted(Counter(f"{f['family']}:{f['verdict']}" for f in primaries).items())),
        "secondary_findings": dict(sorted(Counter(str(f["secondary_class"]) for f in findings if f["finding_class"] == "secondary").items())),
        "refusals": dict(sorted(refusals.items())),
        "unjudged": oracle.get("unjudged") or {},
        "unplanted": sorted({(u.get("operation_id"), u.get("reason")) for u in unplanted}),
        "held_back": infer.get("held_back") or [],
        "held_back_by_reason": infer.get("held_back_by_reason") or {},
        "unverified_liveness": plant.get("unverified_liveness") or [],
        "unavailable_sessions": unavailable,
        "replay_files": replays, "review_entries": len(queue),
    }
    write_json(out / "summary.json", summary)
    write_review_queue(out / "review_queue.json", queue)
    return StageResult("report", outputs={"summary": str(out / "summary.json"), "replay": str(replay_dir)},
                       metrics={"findings": len(primaries), "replay_files": replays, "review_entries": len(queue)})
