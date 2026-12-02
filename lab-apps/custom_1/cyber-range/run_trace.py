#!/usr/bin/env python3
"""Replay valid-sequence traces through the shared OpenAPI-driven reverse proxy.

Start one target-scoped proxy process with src.proxy.addon for the same run ID
before executing the runner. TenantDesk listens on 127.0.0.1:8101 and ShopFlow
on 127.0.0.1:8102. Example:

    python lab-apps/custom_1/cyber-range/run_trace.py \
      lab-apps/custom_1/cyber-range/traces/trace_td_01_ticket_lifecycle.json \
      --run-id "$RUN_ID" --run-dir "runs/tenantdesk/$RUN_ID"

RunTrace preserves ordered DSL steps, actor identity, operation/case/workflow
metadata and producer-consumer values. The shared proxy enforces policy and
writes redacted SQLite, JSONL and HAR artifacts. The --direct option is a
debug-only bypass and never produces KPI-eligible gateway evidence.

Each trace resets its disposable target unless --no-reset is supplied. A
reset is a configured extra method and requires the explicit approval header.
"""
import argparse, hashlib, json, os, sys, time, urllib.error, urllib.request, uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rangelib import Routes, load_json  # noqa: E402

HERE = Path(__file__).resolve().parent
GATEWAY_URL = {"tenantdesk": "http://127.0.0.1:8101", "shopflow": "http://127.0.0.1:8102"}
DIRECT_URL = {"tenantdesk": "http://127.0.0.1:8001", "shopflow": "http://127.0.0.1:8002"}
LAB_KEY = os.getenv("LAB_KEY", "lab-only-synthetic-key")
GATEWAY_DENIALS = ("Not allowlisted", "Kill switch", "Per-run request budget", "Per-operation rate limit",
                   "Manual approval required", "Authenticated operation requires actor token", "Gateway accepts loopback",
                   "Upstream unavailable")
ROUTES = Routes(load_json(HERE / "model/rso_custom.yaml"))


def trace_flag_mode(trace):
    """Return the expected target vulnerability mode declared by this trace."""
    value = trace.get("flags", "disabled")
    if value is None:
        return "disabled"
    if isinstance(value, bool):
        return "enabled" if value else "disabled"
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in {"enabled", "enable", "on", "true", "1"}:
            return "enabled"
        if normalized in {"disabled", "disable", "off", "false", "0"}:
            return "disabled"
    raise ValueError(
        f"trace {trace.get('id', '<unknown>')}: invalid 'flags' value {value!r}; "
        "use 'enabled' or 'disabled'"
    )


GROUND_TRUTH = load_json(HERE / "ground_truth/ground_truth.yaml")
CASES_BY_ID = {case["case_id"]: case for case in GROUND_TRUTH.get("cases", [])}


def vulnerable_if_matches(condition, status, payload):
    """Evaluate the ground-truth vulnerable_if oracle for one HTTP response."""
    rows = payload if isinstance(payload, list) else []
    obj = payload if isinstance(payload, dict) else {}
    if condition.get("status_2xx") and not 200 <= status < 300:
        return False
    if "body_has_key" in condition and condition["body_has_key"] not in obj:
        return False
    if "body_field_eq" in condition and any(
        obj.get(key) != value for key, value in condition["body_field_eq"].items()
    ):
        return False
    if "list_any" in condition and not any(
        all(row.get(key) == value for key, value in condition["list_any"].items())
        for row in rows
    ):
        return False
    if "list_all_have_key" in condition and not (
        rows and all(condition["list_all_have_key"] in row for row in rows)
    ):
        return False
    return True


def expected_flags_for_trace(trace):
    trace_id = trace.get("id")
    return {
        case["flag"]
        for case in GROUND_TRUTH.get("cases", [])
        if case.get("trace_ref") == trace_id and not case.get("is_benign") and case.get("flag")
    }


def validate_target_flags(trace, health):
    """Check that this trace's planted flags match the target's actual runtime mode."""
    mode = trace_flag_mode(trace)
    expected = expected_flags_for_trace(trace)
    if not expected:
        raise RuntimeError(
            f"{trace.get('id')}: no planted vulnerability flags found in ground_truth.yaml; "
            "cannot validate trace flag mode."
        )
    actual = set(health.get("enabled_flaws") or [])
    active_for_trace = expected & actual
    if mode == "disabled" and active_for_trace:
        raise RuntimeError(
            f"{trace['id']}: flags=disabled expects these trace vulnerabilities off, but found "
            f"{sorted(active_for_trace)} enabled. Restart the matching app with its *_ENABLED_FLAWS=NONE "
            "for a fully patched baseline, or remove these IDs from its enabled-flaw list."
        )
    if mode == "enabled" and not active_for_trace:
        raise RuntimeError(
            f"{trace['id']}: flags=enabled expects at least one vulnerability from this trace to be active. "
            f"Expected one of {sorted(expected)}; target reports {sorted(actual)}. "
            "Set TD_ENABLED_FLAWS or SF_ENABLED_FLAWS to one or more listed IDs and recreate the target."
        )
    return {"mode": mode, "expected_flags": sorted(expected), "active_flags": sorted(active_for_trace)}


def subst(value, vars_):
    if isinstance(value, str):
        for k, v in vars_.items():
            value = value.replace("{" + k + "}", str(v))
        return value
    if isinstance(value, dict):
        return {k: subst(v, vars_) for k, v in value.items()}
    if isinstance(value, list):
        return [subst(v, vars_) for v in value]
    return value


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirect)
# Stay comfortably below the shared gateway's default 10 requests/second
# sliding-window budget. Override only when the target gateway config changes.
_REQUEST_INTERVAL = max(0.0, float(os.getenv("RUNTRACE_REQUEST_INTERVAL", "0.15")))
_LAST_REQUEST_AT = 0.0


def _pace_request():
    global _LAST_REQUEST_AT
    now = time.monotonic()
    wait = _REQUEST_INTERVAL - (now - _LAST_REQUEST_AT)
    if wait > 0:
        time.sleep(wait)
    _LAST_REQUEST_AT = time.monotonic()


def http(base, method, path, body=None, headers=None, token=None):
    _pace_request()
    h = {"Content-Type": "application/json", **(headers or {})}
    if token:
        h["Authorization"] = f"Bearer {token}"
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(base + path, data=data, method=method, headers=h)
    try:
        with _NO_REDIRECT_OPENER.open(r, timeout=15) as resp:
            status, raw = resp.status, resp.read()
    except urllib.error.HTTPError as e:
        status, raw = e.code, e.read()
    try:
        payload = json.loads(raw) if raw else None
    except ValueError:
        payload = {"_raw": raw.decode(errors="replace")}
    return status, payload


def gateway_denied(status, payload):
    if not isinstance(payload, dict):
        return False
    if payload.get("gateway_verdict") == "blocked":
        return True
    d = payload.get("detail")
    return status in (403, 502) and isinstance(d, str) and d.startswith(GATEWAY_DENIALS)


def check_expect(exp, payload):
    """Return list of failure strings for the `expect` block of a step."""
    bad = []
    rows = payload if isinstance(payload, list) else []
    obj = payload if isinstance(payload, dict) else {}
    if "no_key" in exp and exp["no_key"] in obj:
        bad.append(f"response exposes forbidden key {exp['no_key']!r}")
    if "no_key_in_rows" in exp and any(exp["no_key_in_rows"] in r for r in rows):
        bad.append(f"rows expose forbidden key {exp['no_key_in_rows']!r}")
    if "no_rows" in exp:
        m = exp["no_rows"]
        if any(all(r.get(k) == v for k, v in m.items()) for r in rows):
            bad.append(f"rows matching {m} must not be returned")
    if "all_rows" in exp:
        m = exp["all_rows"]
        if not rows or not all(all(r.get(k) == v for k, v in m.items()) for r in rows):
            bad.append(f"every row must match {m}")
    if "body_eq" in exp:
        for k, v in exp["body_eq"].items():
            if obj.get(k) != v:
                bad.append(f"body[{k!r}] == {obj.get(k)!r}, expected {v!r}")
    return bad


def redact(h):
    return {k: ("[REDACTED_BEARER_TOKEN]" if k.lower() in ("authorization", "x-lab-key") else v) for k, v in (h or {}).items()}


def redact_payload(value):
    secrets = {"password", "token", "accesstoken", "refreshtoken", "secret", "api_key", "cvv", "otp"}
    if isinstance(value, dict):
        return {k: ("[REDACTED]" if k.lower() in secrets else redact_payload(v)) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_payload(v) for v in value]
    return value


def run_trace(path, base=None, reset=True, verbose=True, direct=False, run_id=None):
    t = load_json(path)
    flag_mode = trace_flag_mode(t)
    app = t["app"]
    base = base or (DIRECT_URL if direct else GATEWAY_URL)[app]
    run_id = run_id or os.getenv("RUNTRACE_RUN_ID") or str(uuid.uuid4())
    sequence_id = f"{run_id}-{t['id']}"
    ctl_run = run_id
    def ctl_headers(actor="lab-control", approval=False):
        h = {} if direct else {"x-runtrace-actor": actor, "x-lab-run-id": ctl_run, "x-lab-sequence-id": sequence_id, "x-lab-workflow-id": t["id"], "x-lab-valid-request": "true"}
        if approval and not direct:
            h["x-range-approval"] = "true"
        return h
    # Validate the target mode before resetting state or issuing any mutating request.
    health_status, health = http(base, "GET", "/_lab/health", headers=ctl_headers())
    if health_status != 200 or not isinstance(health, dict):
        raise SystemExit(f"{t['id']}: cannot read target flag state ({health_status} {health})")
    try:
        flag_state = validate_target_flags(t, health)
    except RuntimeError as exc:
        raise SystemExit(str(exc))
    if verbose:
        print(f"  Target flags: {flag_state['mode']} "
              f"(expected={flag_state['expected_flags']}, active={flag_state['active_flags']})")
    if reset:
        st, p = http(base, "POST", "/_lab/reset", headers={"X-Lab-Key": LAB_KEY, **ctl_headers(approval=True)})
        if st != 200:
            raise SystemExit(f"{t['id']}: reset failed ({st} {p}); are the app{'' if direct else ' and gateway'} up at {base}?")
    tokens, vars_, evidence, failures, denials = {}, {}, [], 0, 0
    for i, step in enumerate(t["steps"]):
        actor = step["actor"]
        gw = {}
        if not direct:
            gw = {"x-runtrace-actor": actor, "x-lab-run-id": run_id, "x-lab-sequence-id": sequence_id,
                  "x-lab-workflow-id": t["id"], "x-lab-step-index": str(i), "x-lab-case-id": step.get("case_id", ""), "x-lab-valid-request": "true"}
            if step.get("approval"):
                gw["x-range-approval"] = "true"
        if step["dsl"] == "login":
            user = actor.replace("actor-", "")
            action, _ = ROUTES.match(app, "POST", "/auth/login")
            if gw:
                gw["x-lab-operation-id"] = action["id"]
                # Login is an explicit bootstrap write and must carry the approval
                # signal required by the shared gateway policy.
                gw["x-range-approval"] = "true"
            st, p = http(base, "POST", "/auth/login", {"username": user, "password": f"pw-{user}"}, gw)
            ok = st == 200 and isinstance(p, dict) and bool(p.get("token"))
            if ok:
                tokens[actor] = p["token"]
            elif gateway_denied(st, p):
                denials += 1
            rec = {
                "step": i, "id": step["id"], "actor": actor, "status": st,
                "ok": ok, "kind": "login",
                **({} if ok else {"problems": [
                    f"login failed: HTTP {st}, response={redact_payload(p)!r}"
                ]}),
            }
        else:
            body = subst(step.get("body"), vars_) if "body" in step else None
            p_ = subst(step["path"], vars_)
            tok = None if actor == "anonymous" else tokens.get(actor)
            if actor != "anonymous" and tok is None:
                login = next(
                    (item for item in reversed(evidence)
                     if item.get("kind") == "login" and item.get("actor") == actor),
                    None,
                )
                detail = (
                    f"login for {actor} failed at step {login.get('id')} "
                    f"(HTTP {login.get('status')}): {login.get('problems', [])}"
                    if login else f"no successful login step exists for {actor}"
                )
                raise SystemExit(
                    f"{t['id']}: step {step['id']} cannot run because {detail}"
                )
            action, params = ROUTES.match(app, step["method"], p_)
            hdr = dict(step.get("headers") or {})
            if gw:
                hdr.update(gw)
                if action:
                    hdr["x-lab-operation-id"] = action["id"]
                obj = ROUTES.object_id(params)
                if obj:
                    hdr["x-lab-object-id"] = obj
                w = step.get("wf")
                if w:
                    hdr["x-lab-wf-workflow"], hdr["x-lab-wf-action"] = w["workflow"], w["action"]
                    if w.get("guard_object"):
                        hdr["x-lab-guard-object"] = subst("{" + w["guard_object"] + "}", vars_) if w["guard_object"] in vars_ else w["guard_object"]
            t0 = time.time()
            st, p = http(base, step["method"], p_, body, hdr, tok)
            want = step["expect_status"] if isinstance(step["expect_status"], list) else [step["expect_status"]]
            blocked = gateway_denied(st, p)
            note = None
            case = CASES_BY_ID.get(step.get("case_id"))
            case_is_active = bool(
                case and not case.get("is_benign")
                and case.get("flag") in set(health.get("enabled_flaws") or [])
            )
            if case and not case.get("is_benign"):
                observed_vulnerable = vulnerable_if_matches(case.get("vulnerable_if") or {}, st, p)
                if case_is_active:
                    problems = [] if observed_vulnerable else [
                        f"expected {case['flag']} vulnerability, but vulnerable_if did not match "
                        f"(status={st}, oracle={case.get('vulnerable_if')})"
                    ]
                else:
                    safe_statuses = case.get("expected_safe_status", want)
                    safe = st in safe_statuses and not observed_vulnerable
                    problems = [] if safe else [
                        f"expected safe result for disabled {case['flag']} "
                        f"(status={st}, safe_statuses={safe_statuses}, vulnerable={observed_vulnerable})"
                    ]
            else:
                problems = [] if st in want else [f"status {st}, expected {want}"]
            if blocked:
                denials += 1
                if actor == "anonymous" and st in want and not case_is_active:
                    note = "blocked by the gateway allowlist (auth_required) before reaching the app"
                else:
                    problems = [f"gateway denied: {p.get('detail')}"]
            # The ground-truth oracle replaces static safe assertions for planted probes
            # when a flaw is enabled. Keep workflow and benign assertions unchanged.
            if not case_is_active:
                if "expect_state" in step and st < 400:
                    got = p.get("status") if isinstance(p, dict) else None
                    if got != step["expect_state"]:
                        problems.append(f"state {got!r}, expected {step['expect_state']!r}")
                if st < 400 and "expect" in step:
                    problems += check_expect(step["expect"], p)
            if st < 400:
                for var, field in step.get("capture", {}).items():
                    vars_[var] = p[field]
            raw = json.dumps({"method": step["method"], "path": p_, "body": body, "status": st, "response": p}, sort_keys=True)
            rec = {"step": i, "id": step["id"], "actor": actor, "case_id": step.get("case_id"), "operation_id": action["id"] if action else None,
                   "request": {"method": step["method"], "url": base + p_, "headers": redact({**hdr, **({"Authorization": "x"} if tok else {})}), "body": redact_payload(body)},
                   "response": {"status_code": st, "body": redact_payload(p)}, "wf": step.get("wf"), "ok": not problems, "problems": problems,
                   "gateway_denied": blocked, **({"note": note} if note else {}),
                   "raw_hash": hashlib.sha256(raw.encode()).hexdigest(), "elapsed_ms": round((time.time() - t0) * 1000, 1)}
        evidence.append(rec)
        if not rec["ok"]:
            failures += 1
        if verbose:
            mark = "PASS" if rec["ok"] else "FAIL"
            extra = f"  <- {'; '.join(rec.get('problems', []))}" if not rec["ok"] else (f"  ({rec['note']})" if rec.get("note") else "")
            print(f"  [{mark}] {i:02d} {step['id']}{' ('+step['case_id']+')' if step.get('case_id') else ''}{extra}")
    return {"trace_id": t["id"], "app": app, "base_url": base, "via_gateway": not direct, "run_id": run_id, "sequence_id": sequence_id,
            "seed": health.get("seed"), "enabled_flaws": health.get("enabled_flaws"), "sequence_kind": t.get("sequence_kind"), "flag_state": flag_state,
            "steps_total": len(t["steps"]), "failures": failures, "gateway_denials": denials, "flags": flag_mode,
            "covers_cases": t.get("covers_cases", []), "steps": evidence}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("traces", nargs="*", help="trace JSON file(s)")
    ap.add_argument("--all", action="store_true", help="run every trace in cyber-range/traces")
    ap.add_argument("--direct", action="store_true", help="bypass the Safety Gateway (debug only, not counted for KPIs)")
    ap.add_argument("--base-url", help="override target URL (single app only)")
    ap.add_argument("--no-reset", action="store_true")
    ap.add_argument("--evidence-dir", default=None)
    ap.add_argument("--run-id", default=os.getenv("RUNTRACE_RUN_ID"))
    ap.add_argument("--run-dir", default=os.getenv("RUNTRACE_RUN_DIR"))
    a = ap.parse_args()
    a.run_id = a.run_id or str(uuid.uuid4())
    files = sorted((HERE / "traces").glob("*.json")) if a.all else [Path(x) for x in a.traces]
    if not files:
        ap.error("give a trace file or --all")
    if a.direct:
        print("WARNING: --direct bypasses the Safety Gateway; this run is not a KPI run.")
    total_fail = 0
    run_results = []
    for f in files:
        print(f"== {f.name}")
        res = run_trace(f, a.base_url, reset=not a.no_reset, direct=a.direct, run_id=a.run_id)
        run_results.append(res)
        total_fail += res["failures"]
        print(f"   {res['steps_total'] - res['failures']}/{res['steps_total']} steps passed, {res['gateway_denials']} gateway denial(s)")
        if a.evidence_dir:
            Path(a.evidence_dir).mkdir(parents=True, exist_ok=True)
            (Path(a.evidence_dir) / f"{res['trace_id']}.evidence.json").write_text(json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")
        if a.run_dir:
            run_dir = Path(a.run_dir)
            trace_dir = run_dir / "runtrace"
            trace_dir.mkdir(parents=True, exist_ok=True)
            (trace_dir / f"{res['trace_id']}.json").write_text(
                json.dumps(res, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
            )
    if a.run_dir:
        run_dir = Path(a.run_dir)
        summary = {
            "run_id": a.run_id or os.getenv("RUNTRACE_RUN_ID"),
            "trace_count": len(run_results),
            "steps_total": sum(item["steps_total"] for item in run_results),
            "failures": total_fail,
            "gateway_denials": sum(item["gateway_denials"] for item in run_results),
            "traces": [item["trace_id"] for item in run_results],
        }
        (run_dir / "runtrace.json").write_text(
            json.dumps({"summary": summary, "traces": run_results}, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
    sys.exit(1 if total_fail else 0)


if __name__ == "__main__":
    main()
