# 3. `allowlist` [CORE]

[Architecture index](../../architecture_indepth.md)

**Allowlist builder.** Spec operations + the scope keys of the configuration file ([§12](../configuration.md)) → `allowlist.generated.json`. The allowlist says only which requests are in scope: entries (`operation_id`, method, route template, `source`: `spec` or `extra_methods`), `excluded_operations`, in-scope hosts as host:port, `undocumented_policy`, and `allowlist_hash`. Generated per run, versioned, never hand-edited, copied into the run folder.

Rules: OpenAPI presence documents an operation; it never authorizes a write. Nothing about whether an operation should be sent is in the allowlist: no destructiveness, tags, approvals, rates or caps ([§10.0](../testing-core.md)). Learned tags live in `tags.json` (DR21). `excluded_operations` is the tester's way to keep an operation from ever being sent; keys are `operation_id` or `"METHOD /path"`. [T] DR44; owner rulings 2026-12-16 ("the gateway only keeps the requests in scope, nothing else"; declared destructiveness and approved patterns deleted).
