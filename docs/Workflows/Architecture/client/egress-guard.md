# 5.4 Runtime egress guard (`src/client/egress_guard.py`, DR18)

[Architecture index](../../architecture_indepth.md)
Purpose: make "one outbound path" true at runtime, so a stray `requests` import, a bug or a shell call cannot reach the target.
- **Install:** `pipeline.runner` installs it before any stage runs, using a Python audit hook (`sys.addaudithook`). Traffic stages refuse to start unless `egress_guard.is_active()` is true; the run record stores `egress_guard: active`.
- **Rule:** a `socket.connect` is allowed only while a context variable set by `GatewayClient` marks an admitted request, and only to the host and port in that admission. Subprocess, `os.system` and `exec` events are denied unless the executable is in `isolation.allowed_executables`, which is empty by default and filled only by the crawl stage from config (Q-31, accepted 2026-12-14).
- **Violation:** raises `EgressViolation`, is logged, counts in `runs.queue_stats.egress_violations` (expected 0), and aborts the run (fail closed).
- **Limits:** in-process only; native extensions or another process can bypass it. It guards against bugs and accidental imports, not a hostile process. Defense in depth is optional: container network rules or OPNsense egress rules, recorded in the threat model.
- **Not in scope:** the lab recorder and RunTrace run in a separate process outside the system.
- **Tests:** a module importing `requests` and connecting directly raises; the client path passes; an admission for host A cannot connect to host B; `curl` via subprocess is denied; a raw thread without the admission context is denied.
