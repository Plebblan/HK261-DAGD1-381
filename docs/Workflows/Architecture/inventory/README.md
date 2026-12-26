# 6. `inventory` (L2) [CORE, next]

[Architecture index](../../architecture_indepth.md)

**In:** `inventory/<target>/inventory.yaml`.

```yaml
hosts: [{base_url: ...}]      # HAR attribution and the login base URL; NOT scope (scope is config only, INVENTORY.md §5)
actors:
  - label: alice
    role: customer            # optional, may be unknown
    tenant: tenant_a          # optional
    identifiers: [alice@lab, u-101]                     # for HAR attribution
    login_operation: null     # optional; this actor's own login operation, else auth.login_operation (Q-78)
    sessions:                 # sessions available for this actor (several allowed)
      - {session_id: alice-1, password: Lab-Alice-1}      # lab only (DR51); logs in with `auth` below (§5.5)
      - {session_id: alice-2, token: <lab token>}         # injected as is, no login
      - {session_id: alice-3, credential: env:ALICE_PW_3} # reference; same as password, value from env
  - label: anonymous
seed_objects: []              # optional, declared only
auth:                         # optional; required when a session has a password or credential: login_flow (§5.5, Q-78)
  login_operation: login        # operation_id or "METHOD /path"
  body: {username: "{identifier.username}", password: "{secret}"}   # placeholders only, never values
  token_from: $.auth_token      # JSON path in the response, or "set-cookie:<name>"
  inject: null                  # null = from OpenAPI securitySchemes; or bearer | cookie:<name> | header:<name>
  refresh_operation: null       # optional; else re-login
  refresh_interval_s: null      # null = from the token exp when it is a JWT
business_rules:               # OPTIONAL (DR31); tester-authored
  object_bindings:
    - {resource: cart,     id: cart_id,     bound_to: user,   owner_field: user_id}
    - {resource: document, id: document_id, bound_to: tenant, tenant_field: tenant_id}
    - {resource: product,  id: product_id,  bound_to: public}
  role_operations:
    customer: {exhaustive: false, allow: [get_cart, add_to_cart, get_order]}
    admin:    {exhaustive: true,  allow: [get_cart, get_order, delete_user]}
  field_policy:               # D8 source (1); Phase 1 (DR31 amended, 2026-12-13)
    - resource: order
      read:  {customer: [id, items, total, status], staff: "*"}
      write: {customer: [items, shipping_address], staff: [status]}
      exhaustive: true        # false: unlisted fields are unknown, not denied
  safe_status_overrides:      # D3 "unless": extra deny statuses per operation
    get_order: [400]
  state_rules:                # optional and partial; overrides mined constraints (DR35)
    - resource: order
      state_field: status
      transitions: [{op: ship_order, from: [paid], to: shipped}]
      invariants: [{id: refund_le_paid, condition: "refunded_total <= paid_amount"}]
```

**Out:** `Inventory` object; `resolve_actor(headers | token) -> (actor, session) | unknown` (token decoded in memory, never persisted).

**`business_rules` semantics**
- Authority: tester-provided; elements enter the model as `human_confirmed`, source `inventory`.
- Unlisted means unknown, not deny, unless the role declares `exhaustive: true`. Object types not listed are unknown.
- Used by S6 to assemble `model_vN` ([§9](../model/README.md)): `object_bindings` and `role_operations` → `access_policy`; `field_policy` → `allowed_field_set` (D8 source 1); `safe_status_overrides` → the D3 exception; `state_rules` → `state_model` (declared transitions and invariants, which override mined constraints). Also used by planting and probe selection. Without it the system works from inferred rules, and ambiguous cases go to `needs_review` (D6).
- All keys are Phase 1 and optional; unknown keys are preserved, not dropped.
- Effect on precision is a hypothesis: compare runs with and without hints.

**Recording and leakage control:** the run record stores `inventory_hash` and `hints_hash`; `policy_source` is derived (`inferred` without hints, `hybrid` with). Hints for lab apps are authored independently of the ground truth (`access_policy.yaml`, flags, planted cases) and never reference planted flaws. The evaluator reports hybrid runs separately and does not score RQ1 inference on them.

**Invariants:** secrets only in a session's `password` or `token` (lab targets, DR51) or as `env:`/`dotenv:` references resolved at use time; literal values registered for redaction on load and never stored, logged, exported or hashed (`inventory_hash` is over `redacted_view()`); a model sees only the redacted view; an `anonymous` actor always exists (D2); the system runs with the optional section absent.

**Tests:** unknown token gives `unknown`; secrets never logged; anonymous always present; conflicting identifiers rejected; unlisted operation stays unknown for a non-exhaustive role and is a deny only for `exhaustive: true`; same for unlisted fields under `field_policy`; hints change `policy_source` and `hints_hash`; unknown keys preserved.
