# Root-level evaluator

The evaluator and every evaluation-derived artifact live here, outside `lab-apps/`.

## Storage contract

- GenSuite hypothetical/test suite: `runs/<run_id>/generated_suite/`
- White-box inferred RSO truth: `evaluate/truth/<run_id>/rso_truth.jsonl`
- White-box inferred Flow truth: `evaluate/truth/<run_id>/flow_truth.jsonl`
- Evaluation results and HTML: `evaluate/results/<run_id>/`
- Human-review queue: `evaluate/results/<run_id>/negative_review.jsonl`

**Truth is evaluator-owned.** It is inferred from the application's white-box model, workflow definitions,
seed/object model, access policy/state graph, and the runtime session metadata supplied for the run.
It must not be stored under `runs/`. The run directory stores GenSuite's hypothetical suite and
raw run evidence only.

## Infer white-box truth

```bash
python evaluate/infer_truth.py \
  --app custom_1 \
  --run-id <RUN_ID> \
  --sessions runs/custom_1/<RUN_ID>/sessions.jsonl
```

The current adapter targets the custom_1 Cyber Range model (TenantDesk and ShopFlow).
Model files are read from `lab-apps/custom_1/cyber-range/`; generated truth is written only
to `evaluate/truth/<RUN_ID>/`.

Session JSONL accepts actor/session metadata (for example `{"app":"tenantdesk","actor_id":"actor-adam","session_id":"opaque-ref","active":true}`).
Never put passwords, bearer tokens, cookies, or raw session secrets in it.

The inference is deterministic and records source provenance. Unknown/unmatched sessions are
marked unresolved; the evaluator must not silently assign an actor or invent permissions.
