"""Contract exports and interchange helpers.

``export_run`` writes the three frozen files of contracts 1.0.0 to
``runs/<target>/<run_id>/exports/``. Every record is validated against its
JSON Schema before anything is written, so a run either exports in full or
not at all. Database access remains behind :class:`Store`.
"""

from __future__ import annotations

import json
import os
from collections import Counter
from datetime import datetime, timezone
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any, Iterable, Iterator, Mapping

from . import contracts
from .store import Store

# Files ``export_run`` writes into the exports folder.
EXPORT_FILES = ("run.json", "events.jsonl", "findings.jsonl", "control.jsonl")


def export_jsonl(rows: Iterable[dict[str, Any]], *, path: str | Path) -> None:
    """Write rows as newline-delimited JSON."""
    with Path(path).open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(_line(row))


def export_dir(runs_root: str | Path, *, target: str, run_id: str) -> Path:
    """``runs/<target>/<run_id>/exports/``; refuses a target or run id that is not one safe path segment."""
    for label, value in (("target", target), ("run_id", run_id)):
        if not value or value in {".", ".."} or "/" in value or "\\" in value:
            raise ValueError(f"{label} is not a safe path segment: {value!r}")
    return Path(runs_root) / target / run_id / "exports"


def contract_event(row: Mapping[str, Any]) -> dict[str, Any]:
    """Map one stored event (``Store.get_events`` row) to an Event 1.0.0 record.

    The store keeps the response body in ``event_responses`` and its headers in
    the response metadata; the contract carries both as ``response_redacted``
    ``{headers, body}``. ``response_complete`` is true only when a response was
    recorded; a blocked or dry-run request never has one.
    """
    response_metadata = dict(row.get("response_metadata") or {})
    has_response = row.get("response_ts") is not None or (
        row.get("gateway_verdict") in {"forwarded", "imported"} and row.get("status") is not None
    )
    response_redacted = None
    if has_response:
        response_redacted = {"headers": response_metadata.pop("headers", {}), "body": row.get("response_redacted")}
    metadata = dict(row.get("metadata") or {})
    if row.get("source_file"):
        metadata["source_file"] = row["source_file"]
    if row.get("elapsed_ms") is not None:
        metadata["elapsed_ms"] = row["elapsed_ms"]
    response_metadata.pop("headers", None)
    if response_metadata:
        metadata["response"] = response_metadata
    valid = row.get("valid_request")
    return {
        "schema": "event",
        "schema_version": contracts.CONTRACT_VERSIONS["event"],
        "event_id": row["event_id"],
        "run_id": row["run_id"],
        "ts": row["ts"],
        "origin": row.get("origin"),
        "sequence_id": row.get("sequence_id"),
        "step_idx": row.get("step_idx"),
        "action_id": row.get("action_id"),
        "step_role": row.get("step_role"),
        "probe_template": row.get("probe_template"),
        "actor": row.get("actor"),
        "session_id": row.get("session_id"),
        "operation_id": row.get("operation_id"),
        "method": row.get("method"),
        "host": row.get("host"),
        "path": row.get("path"),
        "query": row.get("query") or None,
        "route_template": row.get("route_template"),
        "gateway_verdict": row.get("gateway_verdict"),
        "gateway_reason": row.get("gateway_reason"),
        "rule_id": row.get("rule_id"),
        "status": row.get("status") if has_response else None,
        "response_complete": has_response,
        "valid_request": None if valid is None else bool(valid),
        "undocumented": bool(row.get("undocumented")),
        "request_redacted": row.get("request_redacted") or {},
        "response_redacted": response_redacted,
        "raw_body_hash": row.get("raw_body_hash"),
        "request_fingerprint": row.get("request_fingerprint"),
        "response_hash": row.get("response_hash"),
        "normalized_hash": row.get("normalized_hash"),
        "normalization_version": row.get("normalization_version"),
        "before_state_hash": row.get("before_state_hash"),
        "after_state_hash": row.get("after_state_hash"),
        "model_version": row.get("model_version"),
        "metadata": metadata,
    }


def no_verdict_reason(event: Mapping[str, Any]) -> str | None:
    """Eligibility filters for a system ``attack`` step, checked in their contract order.

    Returns the first filter the step fails, or None when it is eligible for a
    Finding. ``actor_unavailable`` has no event (the liveness check stops the
    step before it is sent), so it is counted from the run counters instead.
    """
    if event.get("origin") != "system" or event.get("step_role") != "attack":
        return None
    if event.get("gateway_verdict") != "forwarded":
        return "not_forwarded"
    if not event.get("response_complete"):
        return "incomplete"
    if event.get("valid_request") is not True:
        return "invalid_request"
    return None


def build_run_manifest(run: Mapping[str, Any], events: Iterable[Mapping[str, Any]], findings: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Assemble ``run.json`` from the run row, contract events and findings."""
    by_origin: Counter[str] = Counter()
    gateway: Counter[str] = Counter()
    no_verdict: Counter[str] = Counter()
    for event in events:
        by_origin[event.get("origin")] += 1
        if event.get("origin") in {"system", "crawler"}:
            gateway[event.get("gateway_verdict")] += 1
        reason = no_verdict_reason(event)
        if reason is not None:
            no_verdict[reason] += 1
    judged: Counter[str] = Counter(f["verdict"] for f in findings if f.get("finding_class") == "primary")
    counters = dict(run.get("run_counters") or {})
    no_verdict["actor_unavailable"] += counters.get("actor_unavailable", 0)
    status = run.get("status")
    return {
        "schema": "run",
        "schema_version": contracts.CONTRACT_VERSIONS["run"],
        "run_id": run["run_id"],
        "target": run.get("target"),
        "started_at": run.get("started_at"),
        "finished_at": run.get("finished_at"),
        "status": status,
        "seed_id": run.get("seed_id"),
        "isolation_mode": run.get("isolation_mode"),
        "policy_source": run.get("policy_source"),
        "crawler": dict(run.get("crawler") or {}),
        "hashes": dict(run.get("hashes") or {}),
        "model_version": run.get("model_version"),
        "contracts": dict(run.get("contracts") or {}),
        "counts": {
            "events_by_origin": {origin: by_origin.get(origin, 0) for origin in ("system", "crawler", "import")},
            "forwarded": gateway.get("forwarded", 0),
            "blocked": gateway.get("blocked", 0),
            "dry_run": gateway.get("dry_run", 0),
            "no_verdict": {reason: no_verdict.get(reason, 0) for reason in contracts.NO_VERDICT_REASONS},
            "judged": {verdict: judged.get(verdict, 0) for verdict in contracts.VERDICTS},
            "expectation_missing_by_oracle": {
                name: counters.get(f"expectation_missing_by_oracle.{name}", 0) for name in contracts.ORACLE_TYPES
            },
            "skipped_by_config": counters.get("skipped_by_config", 0),
            "unplanted_operations": counters.get("unplanted_operations", 0),
        },
        "queue_stats": dict(run.get("queue_stats") or {}),
        **({"abort": dict(run["abort"])} if run.get("abort") else {}),
        **({"control_summary": dict(run["control_summary"])} if run.get("control_summary") else {}),
    }


def export_run(store: Store, *, run_id: str, runs_root: str | Path = "runs") -> Path:
    """Write ``run.json``, ``events.jsonl``, ``findings.jsonl`` and ``control.jsonl`` for a finished run.

    ``control.jsonl`` (run-control changes) is provisional 0.x and is not
    schema-validated.

    Fails closed: nothing is written unless every record validates against its
    frozen schema and every Finding points at a stored event of the run.
    Returns the exports folder.
    """
    run = store.get_run(run_id=run_id)
    if run is None:
        raise ValueError(f"unknown run: {run_id}")
    if run.get("status") not in contracts.RUN_STATUSES:
        raise contracts.ContractViolation(f"run {run_id} is not finished (status {run.get('status')!r}); call finish_run first")
    events = [contract_event(row) for row in store.get_events(run_id=run_id)]
    findings = store.list_findings(run_id=run_id)
    for event in events:
        contracts.validate("event", event)
        if "lab" in event["metadata"]:
            # Lab-only labels (case ids, expected outcomes) never appear in events.
            raise contracts.ContractViolation(f"event {event['event_id']} carries lab labels; lab recorder stores are not exportable, so ground truth never leaks into the exports")
    event_ids = {event["event_id"] for event in events}
    for finding in findings:
        contracts.validate("finding", finding)
        if finding["event_id"] not in event_ids:
            raise contracts.ContractViolation(f"finding {finding['finding_id']} points at unknown event {finding['event_id']}")
        if finding["seed"] != run.get("seed_id"):
            raise contracts.ContractViolation(f"finding {finding['finding_id']} seed differs from run seed_id; a finding must come from the run's start state")
    manifest = build_run_manifest(run, events, findings)
    contracts.validate("run", manifest)

    folder = export_dir(runs_root, target=str(run.get("target") or ""), run_id=run_id)
    folder.mkdir(parents=True, exist_ok=True)
    _atomic_write(folder / "events.jsonl", "".join(_line(event) for event in events))
    _atomic_write(folder / "findings.jsonl", "".join(_line(finding) for finding in findings))
    _atomic_write(folder / "control.jsonl", "".join(_line(change) for change in store.list_control_events(run_id=run_id)))
    _atomic_write(folder / "run.json", json.dumps(manifest, ensure_ascii=False, indent=2) + "\n")
    return folder


def _line(row: Mapping[str, Any]) -> str:
    """One compact JSON line."""
    return json.dumps(row, ensure_ascii=False, separators=(",", ":"), default=str) + "\n"


def _atomic_write(path: Path, text: str) -> None:
    """Write through a temporary file and rename, so a reader never sees a partial file."""
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def export_har(store: Store, *, run_id: str, path: str | Path, **filters: Any) -> None:
    """Export forwarded or imported traffic as HAR 1.2, preserving trace metadata."""
    entries = []
    for event in store.get_events(run_id=run_id, **filters):
        if event.get("gateway_verdict") not in {"forwarded", "imported"}:
            continue
        request = event.get("request_redacted") or {}
        response = event.get("response_redacted") or {}
        headers = request.get("headers", []) if isinstance(request, dict) else []
        response_headers = response.get("headers", []) if isinstance(response, dict) else []
        header_list = _har_headers(headers)
        response_header_list = _har_headers(response_headers)
        request_record: dict[str, Any] = {
            "method": event.get("method") or "GET",
            "url": _url(event),
            "httpVersion": "HTTP/1.1",
            "cookies": _har_cookies(header_list, "cookie"),
            "headers": header_list,
            "queryString": _query(event.get("query")),
            "headersSize": -1,
            "bodySize": -1,
        }
        if isinstance(request, dict) and "body" in request:
            body = request["body"]
            content_type = _header_value(header_list, "content-type") or "application/json"
            request_record["postData"] = {
                "mimeType": content_type,
                "text": body if isinstance(body, str) else json.dumps(body, ensure_ascii=False, default=str),
            }
        entries.append({
            "startedDateTime": event.get("ts") or datetime.now(timezone.utc).isoformat(),
            "time": 0,
            "request": request_record,
            "response": {
                "status": event.get("status") or 0,
                "statusText": "",
                "httpVersion": "HTTP/1.1",
                "cookies": _har_cookies(response_header_list, "set-cookie"),
                "headers": response_header_list,
                "content": {
                    "size": -1,
                    "mimeType": _header_value(response_header_list, "content-type") or "application/json",
                    "text": (response.get("body") if isinstance(response, dict) and isinstance(response.get("body"), str) else json.dumps(response.get("body"), ensure_ascii=False, default=str)) if isinstance(response, dict) and "body" in response else "",
                },
                "redirectURL": "",
                "headersSize": -1,
                "bodySize": -1,
            },
            "cache": {}, "timings": {"send": 0, "wait": 0, "receive": 0},
            "_actor": event.get("actor"), "_fieldAccess": event.get("metadata", {}).get("field_access"),
            "_eventId": event.get("event_id"), "_gatewayVerdict": event.get("gateway_verdict"),
        })
    document = {"log": {"version": "1.2", "creator": {"name": "HK261-DAGD1-381", "version": "0.1"}, "entries": entries}}
    Path(path).write_text(json.dumps(document, ensure_ascii=False, indent=2, default=str), encoding="utf-8")


def _url(event: dict[str, Any]) -> str:
    """Full request URL of a stored event."""
    scheme = event.get("metadata", {}).get("scheme", "https")
    host = event.get("host") or ""
    path = event.get("path") or "/"
    query = event.get("query")
    return f"{scheme}://{host}{path}" + (f"?{query}" if query else "")


def _query(value: str | None) -> list[dict[str, str]]:
    """HAR ``queryString`` from a query string."""
    if not value:
        return []
    from urllib.parse import parse_qsl
    return [{"name": key, "value": item} for key, item in parse_qsl(value, keep_blank_values=True)]


def _har_headers(value: Any) -> list[dict[str, str]]:
    """HAR header list from a dict or a list of name/value items."""
    if isinstance(value, dict):
        return [{"name": str(key), "value": str(item)} for key, item in value.items()]
    if isinstance(value, list):
        return [dict(name=str(item.get("name", "")), value=str(item.get("value", ""))) for item in value if isinstance(item, dict)]
    return []


def _header_value(headers: list[dict[str, str]], name: str) -> str | None:
    """First value of header ``name`` (lower-case), if any."""
    for header in headers:
        if header["name"].lower() == name:
            return header["value"]
    return None


def _har_cookies(headers: list[dict[str, str]], name: str) -> list[dict[str, str]]:
    """HAR cookies parsed from every ``name`` header; unparseable headers are skipped."""
    cookies: list[dict[str, str]] = []
    for header in headers:
        if header["name"].lower() != name:
            continue
        parsed = SimpleCookie()
        try:
            parsed.load(header["value"])
        except Exception:
            continue
        cookies.extend({"name": cookie.key, "value": cookie.value} for cookie in parsed.values())
    return cookies
