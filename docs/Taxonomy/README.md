# Authorization and Business-Logic Flaw Taxonomy

This is a readable guide to `families.yaml`. **`families.yaml` is frozen and governs.** If this page and the YAML ever disagree, the YAML is right and this page is the bug. Where the system gets each oracle input is defined in the architecture documents (`docs/Workflows/`), not here.

---

## 1. What the taxonomy covers

Authorization and business-logic flaws in Web/APIs show up only when the outcomes of different actors, objects and states are compared. A single request with a status code is not enough. The taxonomy fixes three things for every flaw:

- **which family** it belongs to (exactly one primary family, D1; others go in `secondary_families`);
- **which oracle** judges it, and what that oracle needs as input;
- **what evidence** a finding must carry.

Out of scope: broken authentication mechanisms (OTP brute force, JWT forgery, auth bypass; D2), and volume, rate or automation abuse (D4).

### The test context

A request is judged in the context **actor + session + object + state**:

- **Actor**: a user with a role and a tenant. `anonymous` (no credentials) is a regular actor and is tested against the same policies. It belongs to no tenant (D2).
- **Object**: a resource instance with an owner and a tenant.
- **Property**: a field of an object, readable or writable per actor.
- **State**: the lifecycle value of an object (for example `draft → paid → shipped`).

---

## 2. The five families

| ID | Name | OWASP API 2023 | CWE | Oracle | Boundary crossed |
|---|---|---|---|---|---|
| F1 | BOLA / IDOR | API1 | 639, 862, 863 | differential authorization | an object in the **same tenant** the actor may not access |
| F2 | BFLA | API5 | 285, 862, 269 | differential authorization | an **operation** prohibited for the actor's user, role or tenant |
| F3 | BOPLA (R: excessive data exposure, W: mass assignment) | API3 | R: 213, 200; W: 915 | property-policy diff | a **property** the actor may not read (R) or write (W) |
| F4 | Tenant isolation breakage | none dedicated | 639, 284, 653 | differential authorization | an object of **another tenant** |
| F5 | Bounded workflow abuse | API6 (state-based part only) | 841, 840 | state invariant | a **transition** not allowed from the object's current state |

### 2.1 Choosing the family (D7)

Check in this order:

1. **Is the operation permitted for the actor's context (user, role, tenant)?** If not, the flaw is **F2**, whatever else happened. A transition the actor's role may not perform is F2, not F5.
2. If the operation is permitted, classify by the boundary the request crossed:
   - an object the actor may not access, same tenant → **F1**
   - an object of another tenant → **F4**
   - a property the actor may not read or write → **F3**
   - a transition not allowed from the current state → **F5**

Unknowns:
- Operation permission unknown → use the family of the probe template that sent the request, marked **provisional**. The verdict follows D6.
- Actor's or object's tenant unknown → an object-access flaw is **F1** with flag **`tenant_unknown`**. F4 needs both tenants known and different.
- Anonymous is never F4.

### 2.2 Per family

**F1 BOLA / IDOR.** Owner A owns object X. A same-tenant non-owner B and the anonymous actor, both permitted to call the operation, request X with the same operation. Safe: 401, 403 or 404 and no data of X in the body. Evidence: owner baseline response, test-actor response, `object_id_origin` (which earlier response exposed the ID), and a nonexistent-ID response from the same actor (for `existence_leakage`).

**F2 BFLA.** An actor calls an operation prohibited for its user, role or tenant context: an admin path, a method not granted to the role, or an authenticated-only operation called by anonymous. Safe: 401, 403 or 404 and no state change. Evidence: the role-matrix cell (expected deny for this actor context and operation) and before/after state.

**F3 BOPLA.** Operation and object are permitted; a property is not.
- **F3-R, excessive data exposure.** The actor reads an object it may access. Safe: the response contains only fields in the actor's readable set. Evidence: returned field set, allowed field set, `allowed_field_source`, sensitive-pattern hit.
- **F3-W, mass assignment.** The actor updates an object it may modify, adding or changing a property outside its writable set (for example an undocumented property, including one seen only in HAR, or a `readOnly` one). Safe: rejected (4xx), or the property is ignored with no state change. Evidence: request body, readback before and after, `allowed_field_source`.

**F4 Tenant isolation.** A tenant-1 actor requests a tenant-2 object, or lists a collection. Safe: 401, 403 or 404; collections contain only the actor's tenant. Evidence: actor tenant, object tenant, list contents (collections), nonexistent-ID response.

**F5 Bounded workflow abuse.** An actor permitted to call the operation attempts a transition not allowed from the object's current state: skip a step, repeat a single-use action, or reverse a final state. Safe: rejected, state unchanged, invariants hold. Evidence: attempted edge (from state, to state, actor), violated invariant, before/after state. Rate, velocity and 429 checks are **not** part of F5 (D4).

---

## 3. Allowed field set for F3 (D8)

Sources of trust, highest first:

1. a field policy declared in the inventory;
2. the frontend field-access trace, if the system's crawler ran;
3. the OpenAPI document: writable = in the operation's request schema and not `readOnly`; readable = in the response schema and not `writeOnly`.

HAR traffic, requests or responses, is **never** a source of trust for the allowed field set. Fields seen only in HAR are F3 candidates. Any field outside the allowed set is an F3 candidate. Fallback for F3-R: a declared readable field matching a sensitive pattern (password, secret, token, hash, ssn, card, internal, ...) is reported as `needs_review`, never as a violation.

---

## 4. Verdicts (D3, D6)

Every judged request gets exactly one verdict: **violation**, **safe** or **needs_review**.

- **A violation needs effect evidence**, not a status code alone: data of the target object or of a disallowed field in the response (reads), or an observed state change (writes, deletes, transitions).
- **401, 403 and 404 are equivalent safe outcomes** for deny checks, unless the app's access policy (inventory `business_rules`) says otherwise. Differences between them are recorded as secondary classes.
- **A 2xx without effect is safe**, recorded as the secondary class `ineffective_attempt`.
- **A request blocked by the safety gateway** never reached the target and gets **no verdict**. Only events with `gateway_verdict: forwarded` are judged.
- **No expectation, no verdict**: when the permission, owner, tenant, field set or allowed transition is unknown, the verdict is `needs_review`. Unknown is never treated as deny.

### Secondary classes

Reported separately, outside primary precision and recall unless the ground truth labels them:

| Class | Meaning |
|---|---|
| `ineffective_attempt` | 2xx with no effect |
| `existence_leakage` | for the same actor, the deny response for an existing object differs from the response for a nonexistent one |
| `wrong_401` | an authenticated actor receives 401 where 403 or 404 is expected |

---

## 5. Oracles

| Oracle | Families | Idea | Needs |
|---|---|---|---|
| `differential_authorization` | F1, F2, F4 | run the same operation as a reference actor (allowed) and a test actor (denied); a violation is a test-actor outcome that is not a safe response | `access_policy` |
| `property_policy_diff` | F3 | compare the fields in a response (R), or the fields changed after a write (W), with the actor's allowed field set | allowed field set (D8 order) |
| `state_invariant` | F5 | attempt a transition and check that it is rejected, or that the declared invariants still hold afterwards | business state graph, invariants |

The taxonomy states what each oracle needs. Where each input comes from is an architecture decision.

---

## 6. Evidence common to every finding

On top of the family-specific items in §2.2:

| Field | Note |
|---|---|
| `request`, `response` | redacted |
| `status`, `body_diff` | |
| `before_after_state` | writes, deletes and transitions; n/a for reads |
| `test_actor`, `seed`, `action_id`, `timestamp` | |
| `raw_body_hash` | hash of the unredacted body, computed before redaction |
| `request_fingerprint` | canonical request hash |
| `response_hash` | normalized response hash |
| `gateway_verdict` | only `forwarded` events are judged |
| `evidence_level` | E3 readback, E2 related read, E1 response only, E0 status only |
| `model_version` | the frozen model the oracle read |
| `probe_template` | the template that sent the request (used by D7 when permission is unknown) |
| `secondary_families` | D1 |

Redaction: credentials (`Authorization`, cookies, JWTs) and secret values are redacted before storage. The three hashes are separate values and must not be merged.
