# 4. `gateway` engine (L3) [CORE]

[Architecture index](../../architecture_indepth.md)

`decide(request, *, allowlist, profile="strict") -> Verdict` is a pure function with no network code. It answers one question: **is this request in scope?** In scope means the host and port are in scope and, under the `strict` profile, the method and path match an allowlist operation (or, for an undocumented request, the `undocumented_policy` admits it). Order of checks: unknown profile → block; missing allowlist (`strict`) → block; non-canonical path → block; host and port not in scope → block; under `scope_only` stop here and forward; method + path match an entry (then `extra_methods`) and the operation is not in `excluded_operations` → forward; otherwise apply `undocumented_policy`. Nothing else. [T] DR3, DR44; owner ruling 2026-12-16.

**Not in the gateway** (each has one owner elsewhere):

| Concern | Owner |
|---|---|
| whether an operation may be sent (learned and producer tags, per-stage rule) | the stage's send policy before `client` is called ([§10.0](../testing-core.md)); crawler: `capture/unsafe_guard.py` (DR37) |
| kill switch and send rate | run control ([§11.2](../pipeline/run-control.md)), read by `client` before every send ([§5.2](../client/README.md) steps 0 and 4) |
| write-ahead audit | `client` ([§5.2](../client/README.md) step 3) |
| dry-run | `client` ([§5.2](../client/README.md) step 2b) |
| request cap (`budgets.max_requests_per_run`, `null` = uncapped; crawler caps) | `client`, counted per run (Q-67) |

**Rules**
- **Direction.** Every outbound request is checked. Inbound responses are passed (size/time caps, decompression limits, redaction still apply in `client`; content is untrusted data). Human capture in external tools is outside the gateway.
- **Redirects.** A 3xx is passed, but each next hop is a new outbound request and re-enters `decide()`. No client follows redirects by itself.
- **Blocked requests.** Out of scope → never sent; caller gets an immediate gateway-marked response (`X-Gateway-Verdict: blocked`); event stored with verdict and reason; counted separately; not safety violations. The safety KPI counts requests that reached the upstream out of scope.
- **Undocumented paths.** `undocumented_policy`: `block` | `allow_and_flag`. No default. (`hold` with approved patterns was deleted, owner ruling 2026-12-16; DR6.)
- **Verdict metadata.** A forwarded verdict carries the matched `operation_id` and `route_template`, so `client` can fill the event. Nothing else.
- **No other input.** The gateway reads neither `tags.json`, nor the non-scope keys of the configuration file, nor any header that claims approval or identity (DR15, DR44).
- **Policy profiles.** `strict` (default): host and port plus the operation allowlist. `scope_only` (crawler, DR23): host and port only; no path or operation allowlist (pages and assets are not API operations). Redirect re-check applies to both.
- **Out of reach.** Requests the target makes on its own (SSRF, webhooks) never pass the gateway; control by lab network isolation (Docker network, OPNsense) and record it in the threat model.

Planning: the engine is fail-closed (missing allowlist, non-canonical path, out-of-scope host, undocumented operation); keep those tests as regressions. Code follow-up (PR-27): done 2026-12-16 for `decide()` (no `config` argument; kill switch, dry run and `allow: false` removed; `excluded_operations` added), allowlist entries (no `destructiveness`, `tags`, `allow`) and config validation (deleted keys rejected). Still open: move `budgets.py`, `kill_switch.py` and `audit.py` from `src/gateway/` to `src/client/`.
