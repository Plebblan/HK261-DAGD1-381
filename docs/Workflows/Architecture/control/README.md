# 10.6 Later modules (summary; semantics in `workflow.md`)

[Architecture index](../../architecture_indepth.md)

| Module | Summary | Key rule |
|---|---|---|
| `control` | file-based review queue (`review_queue.json`, entry format below, Q-95) and a kill-switch control file read through the run-control snapshot ([§11.2](../pipeline/run-control.md)); applying rulings is pending (Q-92) | file-based; no web UI |
| `capture` (crawler) | optional HAR capture assistant for apps with a frontend | every request fulfilled through `client`, scope-only profile, runs only when `crawler.enabled` ([§10.5](../capture/README.md)); capture evidence only |

**Review queue entry** (Q-95; provisional 0.x): `{entry_id, kind (binding | projection | tier | permission | field_set | constraint | conflict | finding), key (resource type or operation_id), element (the model element or finding id), evidence [event ids], proposed (status the tool proposes), decision (accept | reject | null), decided_by, decided_at}`. Entries are grouped by `key`, so one ruling covers every entry of a type or operation (DR29).

**Replay files** (S9, Q-94). For every `violation` and `needs_review` Finding, S9 writes `exports/replay/<finding_id>.http`: the whole sequence (prefix, baseline, readbacks, attack, `nonexistent_id`), each step commented with its `step_role` and `action_id`; ids returned by a create are captured into variables and reused by later steps; credentials are placeholders (`{{alice_token}}`) because tokens are never stored; bodies come from `sequences.jsonl` and `recipes.json` (stored request bodies are redacted, Q-51). It is for manual confirmation: sent by hand (REST Client, Postman, curl), it bypasses the gateway and egress guard, like a manual Burp check, and is outside the safety KPI. Automatic re-execution through `client` is pending (Q-93). [C] Burp "Copy as curl command"; Postman collection variables.

`planting`, `inference`, `probes` and `oracle` were summarised here until v0.10; they now have full sections ([§10.1](../planting/README.md) to [§10.4](../oracle/README.md)).
