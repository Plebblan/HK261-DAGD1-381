# 11.2 Run control: kill switch and throttle (DR43)

[Architecture index](../../architecture_indepth.md)

**One state, one owner.** The orchestrator owns a single `RunControl` state; it is the only writer. Every other module reads an immutable snapshot and pushes signals. One value replaces a separate stop flag and throttle flag that could disagree. [T] owner ruling 2026-12-15.

| Field | Values |
|---|---|
| `level` | `normal` (rate = `rate_max`) · `throttled` (rate < `rate_max`) · `stopped` (latched) |
| `rate` | current requests per second, in `[rate_min, rate_max]`; both configurable (`run_control.rate_min`, `run_control.rate_max`; `rate_max` defaults to `budgets.rate_per_second`, crawler: `crawler.budgets.rate_per_second`) (Q-59) |
| `hold_until` | timestamp or null; set from `Retry-After`; no send before it |
| `seq`, `reason`, `since` | change counter (stamped on every event), last reason, time of last change |

**Signals (push).** Modules never change the state; they push a signal and the orchestrator applies it.

| Signal | Pushed by | Trigger | Effect |
|---|---|---|---|
| `congestion` | `client` (response path) | response 429 or 504; request timeout. Latency excursion: off, TODO (Q-57) | multiplicative decrease, at most once per request sent (coalesced); a 429 step is re-sent once after the wait (rule 5) |
| `congestion` | `store` (`StoreWriter`) | queue pressure ≥ `throttle_threshold` | multiplicative decrease, coalesced to at most one per `max(1/rate, SRTT)` |
| `hold(until)` | `client` (response path) | `Retry-After` on a 429 | `hold_until = max(hold_until, until)`; above `max_retry_after_s` → `stop(retry_after_exceeds_cap)` |
| `ack` | `client` | clean response (none of the above) | input for additive increase; never raises the level by itself |
| `stop(reason)` | operator (`control` kill file or SIGINT/SIGTERM); `client` response path (502 or 503: `target_server_error`; persistent congestion: `target_unresponsive`); `store` (writer failed after retries: `writer_unhealthy`, Q-60); `egress_guard`; `runner` | see rule 1 | `level = stopped`; latched |

**Who sends target signals (DR3 kept).** Signals about the target are pushed from the response path of the safety path, that is `client` step 5 ([§5.2](../client/README.md)), the only code that sees responses. `decide()` stays a pure function of the request and never pushes or reads responses. "The gateway pushes" in the owner's ruling of 2026-12-15 means this response path. [T] DR3, DR13.

Status mapping (owner ruling 2026-12-15, Q-58): **429 → throttle** (and hold on Retry-After); **504 and timeouts → throttle** (a timeout is the loss analog in TCP, [S] RFC 6298); **502 and 503 → stop**, a server-side problem ([S] RFC 9110 §15.6.3, §15.6.4). Not a signal: **500**. RFC 9110 §15.6.1 defines it as an unexpected condition in the server; for a tester it is usually caused by the probe's own input, and REST fuzzers report it as a bug, not as load ([P] RESTler, Atlidakis et al. ICSE 2019). Audit note: a 503 is usually temporary (RFC 9110 says the server "is currently unable" to handle the request, often with Retry-After), so stopping on it is the conservative choice; [A] based on the assumption that a lab target answering 503 is not in a state worth testing.

**Rules**
1. **Stop latches.** No signal and no timer leaves `stopped`. The run ends `aborted`, with the reason in `run.json` `abort` (Q-55). Stop reasons (open list): `kill_switch`, `stage_not_implemented`, `stage_error`, `egress_violation`, `target_server_error`, `target_unresponsive`, `retry_after_exceeds_cap`, `writer_unhealthy`. [T] owner rulings 2026-12-15.
2. **Down by anyone, up only by the orchestrator.** Signals can only lower the rate, add a hold, or stop. Only `RunControl` raises the rate, and only after `quiet_period_s` with no congestion signal (counted from the end of any hold).
3. **Read before every send.** `client` reads the snapshot at step 0 and again at step 4 ([§5.2](../client/README.md)), right before the socket send. The stop guarantee is: no request whose send step starts after the stop is published. The single in-flight request (DR28) cannot be recalled, so stop latency is at most one request timeout.
4. **Retry-After overrides the rate, only to slow down.** The next send waits for `max(last_send + 1/rate, hold_until)`. A Retry-After never makes sending faster. Both forms (delay-seconds and HTTP-date) are parsed. [S] RFC 9110 §10.2.3; RFC 6585 §4 (429 may carry it). A 503 stops the run, so its Retry-After is only logged.
5. **A throttled step is re-sent once.** A 429 says nothing about authorization, so it is never judged. After the decrease and any hold, `client` re-sends the same step once (new `event_id`, same `action_id`; it counts toward the budget). The first attempt stays in the store and the export as evidence only: it carries `metadata.resent_as = <new event_id>`, is not judged, and is counted in `run.json` `control_summary.resent_steps`, so nothing is dropped silently. If the re-sent step also gets 429, it is judged `needs_review` with `review_reason: throttled_response`, never `safe`. A 429 on a prefix or baseline step is handled the same way; a second 429 there makes the sequence invalid as usual (`valid_request = false`). [T] owner ruling 2026-12-15. Re-sending a write rests on [A] the assumption, stated by the owner, that a server answering 429 did not process the request. RFC 6585 §4 does not guarantee it (an application-level limiter can run after the handler), and RFC 9110 §9.2.2 limits automatic retries to idempotent requests; the sequence's readback, which still runs after the re-send, is the guard: an effect from either attempt is seen there (Q-56).
6. **Persistent congestion stops the run.** `consecutive_floor_signals` congestion signals in a row while `rate = rate_min` → `stop(target_unresponsive)`.
7. **Writer failure aborts the run.** When the evidence writer fails to commit after `writer_retries` consecutive attempts (`audit_unavailable`), `store` pushes `stop(writer_unhealthy)`: no evidence is being recorded, so the run cannot continue. An exhausted request budget ends the current traffic stage, not the run. [T] owner ruling 2026-12-15 (Q-60); the retry count is [A].
8. **Every change is logged** with old and new values, source, reason and the triggering `event_id`: store table `control_events`, exported as `exports/control.jsonl` (provisional 0.x; owner ruling 2026-12-15, Q-54). Every HTTP event carries the state it ran under in `metadata.control = {level, rate, seq}` (open field; no contract change).

**AIMD.** The rate follows additive-increase / multiplicative-decrease, as in TCP congestion control. Serial execution (DR28) fixes the window at one request, so AIMD acts on the **rate**, not on a window.

| Parameter | Default | Evidence |
|---|---|---|
| start rate | `rate_max` | [A] Based on the assumption that the configured maximum rate is already a rate the tester judged safe for the lab target, so no slow start is needed. |
| decrease `beta` | 0.5 (`rate = max(rate_min, rate × beta)`) | [S] RFC 5681 §3.1 (ssthresh = FlightSize/2 on loss); [P] Jacobson, "Congestion Avoidance and Control", SIGCOMM 1988; [P] Chiu & Jain, Computer Networks and ISDN Systems 17(1), 1989 (AIMD with any 0 < beta < 1 converges to an efficient, fair operating point). Gentler alternative: 0.7 ([S] RFC 9438, CUBIC). |
| one decrease per reaction | per request sent (client); per `max(1/rate, SRTT)` (store) | [S] RFC 5681 §3.2 and RFC 6582: one reduction per loss event within a window; the window here is one request. |
| increase `alpha` | +1 request/s every `increase_interval_s` = 10 s without a congestion signal, up to `rate_max` | [S] RFC 5681 §3.1 (about one segment per RTT in congestion avoidance) gives the shape; the 1 req/s and 10 s values are [A] based on the assumption that a 10 req/s lab maximum should recover from half rate in under a minute. |
| `quiet_period_s` | 30 | [C] Kubernetes HPA uses a stabilization window (default 300 s for scale-down) against flapping; [A] based on the assumption that 30 s covers a lab target's short overload bursts. |
| `rate_min` / `rate_max` | 0.5 request/s / `budgets.rate_per_second`; both configurable (Q-59) | [A] based on the assumption that one request every 2 s is still useful progress for a demo run; the maximum is the tester's configured rate [T]. |
| `consecutive_floor_signals` | 5 | [S] RFC 1122 §4.2.3.5 sets a give-up threshold for retransmissions (R2); the value 5 is [A]. |
| `max_retry_after_s` | 300 | [A] based on the assumption that a hold longer than 5 minutes means the target is unavailable for testing. |
| `writer_retries` | 5 | [A] based on the assumption that five consecutive failed commits mean the writer is unhealthy, not briefly slow. |
| latency signal | **off (TODO, Q-57)**; design when enabled: per-operation SRTT/RTTVAR with alpha 1/8, beta 1/4, signal when a sample > SRTT + 4·RTTVAR after ≥ 5 samples | estimator: [S] RFC 6298 §2; delay as a congestion signal: [P] Brakmo & Peterson, TCP Vegas (IEEE JSAC 1995), [S] RFC 6817 (LEDBAT); threshold use is [A]. |

**Dependency direction.** `client` (L3) and `store` (L1) must push to the orchestrator (L7) without importing it. A `ControlPort` protocol (`snapshot()`, `push(signal)`) lives in `common` (L0); `RunControl` implements it and is injected through `RunContext`. [P] Martin, "The Dependency Inversion Principle", C++ Report 1996. The gateway engine takes the `stopped` flag as an argument and stays pure (DR3).

**Sketch** (structure only; not code to copy):

```python
# common/control.py  (L0)
class Level(Enum): NORMAL, THROTTLED, STOPPED
@dataclass(frozen=True)
class ControlState: level; rate; ceiling; hold_until; seq; reason; since
@dataclass(frozen=True)
class Signal: source; kind  # congestion | hold | ack | stop
              reason; until=None; event_id=None
class ControlPort(Protocol):
    def snapshot(self) -> ControlState: ...
    def push(self, sig: Signal) -> None: ...

# pipeline/run_control.py  (L7): the only writer
class RunControl(ControlPort):
    # lock around apply(); snapshot() returns the current immutable ControlState (atomic swap)
    # apply(): stopped → ignore everything; stop → latch, log, done
    #          hold → extend hold_until (cap → stop); congestion → coalesce, rate*beta, floor rule
    #          ack / timer → additive increase only after quiet_period
    # every change → store.append_control_event(old, new, signal)

# pipeline/stages.py: registry; unbuilt stage = stub raising NotImplementedError
# pipeline/runner.py: try stage.run(ctx) / except NotImplementedError → push stop(stage_not_implemented)
# control/kill_file.py: polls the kill-switch file (1 s) and on SIGINT/SIGTERM pushes stop(kill_switch)
```

Tests: stop latches against later `ack` and timers; a stop published during the write-ahead commit prevents the send; a congestion burst gives one decrease per request; a 429 is re-sent once and a second 429 gives `needs_review` (`throttled_response`), never `safe`; 502 and 503 stop the run, 504 and timeouts decrease, 500 changes nothing; Retry-After as seconds and as HTTP-date; Retry-After above the cap stops the run; five failed commits stop the run with `writer_unhealthy`; an unbuilt stage gives `aborted` with a complete export; each change appears once in `control.jsonl`.
