# 13. Lab side (not part of the system)

[Architecture index](../architecture_indepth.md)

## 13.1 RunTrace and the mitmproxy recorder
Purpose: stand in for human, browser or Burp capture on apps with no frontend. RunTrace drives valid sequences (and exploratory ones) as each actor through a mitmproxy instance that records the traffic; the result is a HAR the system ingests like any human capture.

Requirements on the recorder and RunTrace output:
1. **Clean HAR.** No custom headers on the wire, no case ids or expected outcomes in any HAR field. `x-lab-*` headers are removed from RunTrace's requests; if any remain, `ingest` rejects the file.
2. **Per-actor files.** Emit one HAR per actor (the architecture's fallback attribution) so attribution does not depend on an extension field.
3. **Faithful credentials.** The ingest actor map decodes tokens in memory, so the HAR must carry the original `Authorization`. The existing export redacts it, so the recorder needs a raw-HAR writer for lab synthetic credentials; `ingest` redacts when it stores.
4. **No enforcement needed.** The target is a local lab app; the recorder does not need allowlists, budgets or audit writes. It may keep a loopback-only guard.
5. **Location and dependencies.** Lives under `lab-apps/tools/recorder/`; `mitmproxy` moves from the system dependencies to a lab extra; `src/proxy/client.py` (RunTrace's urllib client) moves out of `src/`.

## 13.2 Sidecar and ground truth
- **Sidecar** (`sidecar.json`): per step `workflow_id, sequence_id, step_idx, intended_actor, object_refs, valid_request, expected`, keyed to HAR entries by an opaque ordinal assigned by the recorder (decision Q-7). `case_id` lives only in the ground-truth file.
- **Evaluator (`eval/`)** is the only place that joins sidecar and ground truth to events, after execution. Unjoined events and steps are reported, not dropped. Ground truth (`planted` and `benign`, `development` vs `held-out`) is never an input to the tool.

## 13.3 Evaluation outputs
Workflow, operation, role/object-pair coverage; valid-sequence rate; provenance rate; planted-case coverage; precision, recall, FPR per family; planting coverage; verdict distribution by evidence level; inferred-vs-ground-truth model comparison (measures RQ1). Events with `gateway_verdict` other than `forwarded` are excluded and reported separately. Freeze metrics, split and model before the measurement run.
