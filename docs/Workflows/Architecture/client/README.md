# 5. `client` (L3) [CORE]

[Architecture index](../../architecture_indepth.md) · Also here: [runtime egress guard (§5.4)](egress-guard.md)

## 5.2 Gateway client (`src/client/gateway_client.py`)
The only HTTP client in the codebase; fixed in-scope base URL; acts as a TLS **client** only. The API is async (the writer is async); the transport is stdlib `http.client`, which never follows redirects by itself.
0. read the run-control snapshot (DR43, [§11.2](../pipeline/run-control.md)); wait for the next send slot (`1/rate`, or the Retry-After hold if later);
   if the snapshot is `stopped`, return without sending (the stage ends; nothing was attempted);
1. normalize → `decide()` (scope only, [§4](../gateway/README.md));
2. on `forwarded`, the gateway returns an admission token;
2b. if `dry_run`, commit the event with `gateway_verdict = dry_run` and return without sending (the frozen field keeps its name; the value is set by `client`, not by `decide()`);
3. write-ahead commit of the request-side event;
4. re-read the snapshot; if `stopped`, do not send (the step is committed with `response_complete = false` and `metadata.not_sent_reason = kill_switch`); else send; the send function accepts only a request carrying an admission token;
5. commit the response side; classify the response and push a signal if it is one ([§11.2](../pipeline/run-control.md)); then return the response.

Rules: at most one request in flight (serial execution, DR28); a `profile` argument selects `strict` (default) or `scope_only` (crawler only, DR23); no automatic redirects; assert the prepared URL equals the canonical URL (some libraries re-encode); a boundary test fails if any module outside `src/client/` imports `requests`, `httpx` or `urllib`; actor, run, sequence and step identity are attached by the caller's run context, never taken from request headers; `client` does not decide whether an operation may be sent (the caller has already asked the send policy, [§10.0](../testing-core.md)).

Tests: redirect to an out-of-scope host is blocked at the next hop; approval headers have no effect; audit failure means no request sent; prepared URL equals canonical URL.

## 5.3 TLS
The client is the only TLS endpoint; no CA to install; nothing terminates TLS. A self-signed lab certificate is trusted explicitly via `tls.upstream_trust`; if verification must be relaxed, restrict it to the in-scope lab host in config. A plain-HTTP lab port may be used for early tests; TLS is still completed in Phase 1.

Planning (§5): next module after `ingest` and the analyzer start; it is on the critical path for the Phase 1 baselines.
