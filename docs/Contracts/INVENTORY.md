# Input Contract: `inventory.yaml` 1.0.0

**Status: DRAFT 1.0.0**, for owner inspection (requested by the owner 2026-12-14). Not frozen until the owner accepts it; then the `CHANGELOG.md` entry moves from draft to frozen.
**What it is:** the tester-authored description of a target's actors and, optionally, its business rules: `inventory/<target>/inventory.yaml`. It is an **input** contract (what the tool reads), unlike `README.md` in this folder, which covers the **output** contracts handed to evaluation.
**Files:** this text (normative) · `inventory.schema.json` (version in its `$id`) (JSON Schema draft 2020-12; if it disagrees with this text, this text wins) · `examples/inventory.*.example.yaml` (non-normative; all validate).
**Built on:** DR31 (inventory with sessions and optional business rules), DR41 (versioning rules), DR42 (Phase 2 AI proposal, for `provenance`), `families.yaml` D2, D3, D6, D8.

---

## 1. Rules of the file

1. **Secrets only in sessions, never in outputs** (DR51, owner ruling 2026-12-19; lab targets with throwaway accounts). A session holds its secret either **written in the file** (`password`, which logs in with the `auth` block, or `token`, injected as is) or as a **reference** (`env:NAME`, `dotenv:NAME`, `login_flow`). No other key may hold a secret (the secret scan rejects it). Secret values are never stored, logged, exported, hashed or shown to a model: the loader registers every literal value for redaction, and only the redacted view of the inventory (secrets replaced by `[REDACTED]`) may be hashed into `inventory_hash` or put in a prompt. An inventory with literal secrets must not be committed for a non-lab target.
2. **Required:** `schema_version`, `target_id`, `actors`. Everything else is optional; the tool runs with no `resources` and no `business_rules` (DR31).
3. **Open world.** Anything not listed is **unknown**, never deny. A deny comes only from an entry marked `exhaustive: true` (DR31; `families.yaml` D6: unknown is never treated as deny).
4. **Every name resolves.** Operations, resources, roles and tenants named in the file must exist (§6).
5. **Unknown keys are rejected**, except keys starting with `x-`, which are kept and never read by the pipeline (the OpenAPI extension convention).
6. **Not scope.** The inventory never decides what the tool may send. Scope and the allowlist come only from `config.yaml` (§5).

## 2. Top-level keys

| Key | Required | Content |
|---|---|---|
| `schema_version` | yes | `"1.0.0"` |
| `target_id` | yes | same as the `config/<target>/` folder name |
| `hosts` | no | `[{base_url}]`: used to attribute HAR entries and to log in. Not scope |
| `roles` | no | registry `[{name, description}]`; if present, every role used elsewhere must be listed |
| `tenants` | no | registry `[name]`; if present, every tenant used elsewhere must be listed |
| `actors` | yes | §3 |
| `seed_objects` | no | objects that exist before the run: `{resource, id, owner, tenant, state}` |
| `auth` | no | §3.1; required when any session has a `password` or uses `credential: login_flow` |
| `resources` | no | §4.1: ties resource names to the OpenAPI document |
| `business_rules` | no | §4.2–4.6 |
| `x-*` | no | free extension keys |

## 3. Actors

| Key | Required | Content |
|---|---|---|
| `label` | yes | unique; `anonymous` is reserved |
| `role` | no | omitted = role unknown |
| `tenant` | no | omitted or `null` = no tenant |
| `identifiers` | no | claim or field name → value or list of values (`username`, `user_id`, `sub`, `email`, ...): how HAR traffic and tokens are attributed to this actor |
| `sessions` | for any actor that logs in | `[{session_id, password \| token \| credential}]`, exactly one of the three: `password` (literal; logs in with `auth`, filling `{secret}`), `token` (literal; injected as is, no login), `credential` (reference `env:NAME`, `dotenv:NAME` or `login_flow`). Several sessions per actor are allowed and needed for inferred allow cells (≥ 2 sessions, `workflow.md` §5.1) |
| `login_operation` | no | `operationId` or `"METHOD /template"` this actor logs in with, for a target with a login operation per role or tenant; omitted = `auth.login_operation`. Needs the `auth` block, whose other keys still apply (§3.1) |

- **`anonymous`** always exists: the loader adds it when absent (D2). Declared, it may not have `sessions`, `role`, `tenant` or `login_operation`.
- Two actors may not share an identifier value for the same claim (the loader rejects it).

### 3.1 `auth` (how sessions log in)

| Key | Required | Content |
|---|---|---|
| `login_operation` | yes | `operationId` or `"METHOD /template"` of the login operation, for every actor that names none of its own (§3) |
| `body` | no | request body template; placeholders `{secret}` (the session's `password`, or the value its `credential` resolves to) and `{identifier.<claim>}` (the actor's identifier for that claim, e.g. the username); a secret-named key must hold a placeholder, never a literal |
| `token_from` | yes | JSON path in the login response (e.g. `$.auth_token`), or `set-cookie:<name>` |
| `inject` | no | `bearer`, `cookie:<name>` or `header:<name>`; omitted = from the OpenAPI `securitySchemes` of the operations |
| `refresh_operation` | no | operation that refreshes a token; omitted = log in again |
| `refresh_interval_s` | no | seconds between refreshes; omitted = from the token's `exp` when it is a JWT |

**Several login operations.** An actor is only ever logged in at its own operation; its credentials are never tried at another one. All login operations of a target share `body`, `token_from` and `inject`. A target whose logins differ in those needs a `token` for the other actors.

Used only by the tool's `session` module (`architecture_indepth.md` §5.5, DR47). Login and refresh are sent through the safety path and are never test steps (`families.yaml` D2). `auth` is not a business rule: it changes `inventory_hash`, not `hints_hash` or `policy_source`.

## 4. Resources and business rules

How each key enters the frozen model (`model_vN`, S6): every element becomes `source: inventory`, `status: human_confirmed`, and the run record carries `inventory_hash`, `hints_hash` and `policy_source: hybrid` whenever `business_rules` is present.

### 4.1 `resources`
`{name, id_params, schemas?, operations?}`. `id_params` are the path or query parameters that identify one instance (e.g. `book_title`, `ticket_id`). `schemas` and `operations` are optional hints for the analyzer. All resource names used in `business_rules` and `seed_objects` must be declared here.

### 4.2 `object_bindings` → `access_policy` (F1, F4)
`{resource, bound_to: user | tenant | public, owner_field | tenant_field}`. `user` needs `owner_field`; `tenant` needs `tenant_field`. `bound_to: user` declares only the user binding: whether the type is also tenant-bound is still inferred (Q-104). A resource with no binding is unknown, and its ownership is inferred (`workflow.md` §5.1).

### 4.3 `role_operations` → `access_policy` (F2)
A list of entries `{role, tenants?, exhaustive?, operations?, paths?}`; at least one of `operations` and `paths`.
- **Allow-only.** An entry lists what the role is meant to use. There is no deny list.
- **`tenants`** limits the entry to actors of that role in those tenants. Without it the entry applies to the role in every tenant. This is how a permission bound to a role *and* a tenant is written (F2: the operation is not permitted for the actor's role/tenant/anonymous context).
- **`paths`** is a shorthand: an optional method (or `*`) and a path glob (`*` one segment, `**` any). The loader expands it into the matching spec operations; the expansion is what enters the model. A glob that matches nothing is a warning.
- **Deny.** For an actor, an operation is `deny` only if no entry that applies to the actor lists it **and** at least one entry that applies is `exhaustive: true`. Otherwise it is `allow` (listed) or `unknown`.
- Operations are referenced by OpenAPI `operationId`, or `"METHOD /template"` exactly as in the spec. The same path can be allowed for one method and not another, which is why the key is the operation, not the path.

### 4.4 `field_policy` → `allowed_field_set` (F3), D8 source 1
`{resource, read?, write?, sensitive?, exhaustive?}`. `read` and `write` map role → field list, or `"*"` for all fields. `sensitive` adds fields to the frozen sensitive-pattern list for that resource. With `exhaustive: false`, unlisted fields are unknown; with `true`, they are not allowed for the listed roles.

### 4.5 `safe_status_overrides` → D3
Operation → extra statuses (400–599) that count as a deny besides 401/403/404 ("unless the app's access policy says otherwise").

### 4.6 `state_rules` → `state_model` (F5)
`{resource, state_field, states?, initial?, final?, transitions?, single_use?, exhaustive?}`.
- `transitions`: `{op, from: [states], to}`.
- `final`: no state-changing operation is allowed from these states (reversing a final state).
- `single_use`: operations that may succeed at most once per object (repeating a single-use action).
- `exhaustive: true`: a transition not listed from the current state is not allowed (skipping a step). With `false`, it is unknown.
- Declared rules override mined constraints for the same transition (DR35).
- Only state order is expressed here; rate, volume and numeric limits are outside F5 (`families.yaml`) and have no key.

## 5. Why `hosts` is not scope

Scope and the allowlist are built at S3 from the spec and `config.yaml` only. Two reasons it cannot come from the inventory:
1. **One source of scope.** Two files that both define scope can disagree, and the safety KPI (zero out-of-allowlist requests) needs one authority.
2. **Attacks are off-policy by design.** An F2 probe *is* a role calling an operation it should not use. If per-role permissions fed the gateway, the gateway would block exactly those probes. The gateway decides *may the tool send this*; `role_operations` decides *should this actor succeed*.

## 6. What the loader checks

Checks that need the spec (operation references, `paths` globs, field names) run when the spec is loaded, through `Inventory.resolve_against_spec(spec)`; a resource's fields are its `schemas`, else the request and response bodies of its `operations`, and a resource with neither is not checked (one warning).

| Check | On failure |
|---|---|
| JSON Schema | error, refuse to load |
| Secret scan (a secret-named key anywhere but a session's `password` or `token`) | error |
| Duplicate actor label; shared identifier value; `anonymous` with sessions, role, tenant or `login_operation`; an actor's `login_operation` without `auth` | error |
| Role or tenant not in `roles`/`tenants` (when those registries are present) | error |
| Operation reference not in the spec; `paths` glob matching nothing | warning; element ignored, counted in the ingest report |
| Resource not in `resources`; `owner_field`/`tenant_field`/`state_field` not in the resource's schema | warning; element ignored, counted |
| A `field_policy` field not in the resource's schema | warning; the field is ignored, counted |
| `bound_to: tenant` with fewer than two tenants among actors | warning (F4 needs both tenants known) |
| Deprecated forms (§8) | warning |

## 7. `provenance` (reserved for Phase 2)

Any element in `roles`, `resources` and `business_rules` may carry `provenance: {origin: human | llm, source {doc_sha256, quote, locator}, model, prompt_id, prompt_sha256, review {status, by, at}}`. Optional and ignored by the Phase 1 pipeline. Under DR42 (proposal A1), model output goes to a separate `inventory.candidates.yaml` with the same schema and required provenance; the loader never reads that file, and only reviewed elements are copied into `inventory.yaml`. A model is given only the redacted view of the inventory (rule 1) and may not propose `hosts`, `auth`, sessions or credentials, any `exhaustive: true`, or `safe_status_overrides`.

## 8. Changes from the earlier sketch, and migration

| Item | Before | 1.0.0 |
|---|---|---|
| Version header | none | `schema_version`, `target_id` |
| `hosts` | `"host:port"` strings (files); `{base_url, allowed_paths}` (in-depth §6 sketch) | `{base_url}` only; `allowed_paths` removed (§5). The string form is accepted as **deprecated** until 2.0.0 |
| Credentials | one `credential_source` per actor (files) | `sessions[]`; `credential_source` accepted as **deprecated** shorthand for one session; a bare `NAME` is read as `env:NAME` (deprecated) |
| `identifiers` | map (files) / list (sketch) | map, value or list of values |
| `role_operations` | map role → `{exhaustive, allow}` | list of entries with `tenants` and `paths` (§4.3) |
| Resource and operation names | free text | declared `resources`; `operationId` or `"METHOD /template"` |
| `field_policy.sensitive` | — | new |
| `state_rules.invariants` (free condition string) | — | replaced by typed `final` and `single_use`; numeric invariants dropped (outside F5) |
| Unknown keys | rejected (loader) / preserved (DR31) | rejected, except `x-*` (kept) |

The three current files (`config/custom`, `shopflow`, `tenantdesk`) validate once `schema_version` and `target_id` are added, using only deprecated forms (checked 2026-12-14). The loader needs the new keys (closes PR-18 and PR-22 when done).

## 9. Versioning

Same rules as `README.md` §9: optional keys and new open values are MINOR; removing or renaming a key, making one required, or changing meaning (for example, what `exhaustive` denies) is MAJOR. Deprecated forms are removed only in 2.0.0.
