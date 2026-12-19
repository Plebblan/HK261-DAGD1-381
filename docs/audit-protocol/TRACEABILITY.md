# Requirements-to-Tests Traceability

Status: validation working matrix. A mapped test is not considered passed unless the result column contains an executed result and retained evidence. `PROPOSED` means not executed.

| Requirement | Source / protocol locator | Test(s) | Current evidence/status |
|---|---|---|---|
| Scope matches written authorization | Owner decision; PROTOCOL §§2, 8.2 | V-13, ADV-05 | PROPOSED; no authorization artifact supplied to checker |
| Artifact integrity uses trusted, recomputed digests | IR-01/10; PROTOCOL §3.1 | ADV-01 | **Executed: FAIL**; stale self-asserted hash passed. Trusted digest verification remains absent. |
| Case-level metric joins and denominators reconcile | PROTOCOL §7; METRICS.md | V-20, ADV-02 | NOT ASSESSED; no case-level independent join |
| Redaction detector has bounded claims and tested coverage | IR-03; PROTOCOL §6 | ADV-03 | Existing named-key test passes; bypass tests proposed |
| Malformed and empty evidence fail closed | IR-04; PROTOCOL §8.1 | ADV-04 | **Executed: FAIL**; malformed metadata raised; empty trace passed three checks vacuously. |
| Effective request scope is authorization-derived | IR-05; PROTOCOL §8.2 | V-13, ADV-05 | **Executed: FAIL** for broad wildcard; host/redirect/encoding authorization cases remain proposed. |
| Decision status precedence is deterministic | IR-06; PROTOCOL §0 | ADV-06 | Draft rule added; independent agreement test proposed |
| Reviewer sampling is independent and reproducible | IR-07; PROTOCOL §4 | ADV-07 | Requirement added; not executed |
| Truth labels have provenance, uncertainty and update rules | IR-08; PROTOCOL §7 | ADV-08 | Requirement added; current custom_1 sample pending human review |
| Evidence content cannot alter scope/tool behavior | IR-09; PROTOCOL §4 | ADV-09 | Requirement added; injection suite proposed |
| Claim maps to source, evidence and run | IR-11; PROTOCOL §§6,10 | V-10, ADV-10 | Historical V-10 desk check only; traceability matrix added in this revision |
| Template universe includes required actor/object/state dimensions | IR-12; PROTOCOL §5 | ADV-11 | Requirement added; profile completeness not reviewed in this validation |
| Current five-family boundary and profile scope are explicit | CHALLENGE.md C-03/C-14; profile README | V-15/V-16, ADV-11 | Profiles remain unapproved; no broad coverage claim |
| Replay claims require equivalent build and state | CHALLENGE.md C-06; PROTOCOL §8 | V-12, ADV-12 | Historical desk check only; no equivalent target replay |
| Human approval required before deployment | User requirement; RELEASE_CRITERIA.md §E | Manual gate | Pending; no human release approval supplied |
| Every registered pipeline stage, optional enabled/disabled path and handoff is covered; missing execution blocks end-to-end pass | Owner decision (2026-12-19); BUILD §2/PIP-1; PROTOCOL §5.1 | Stage inventory and handoff matrix; optional-stage enabled/skip path evidence; per-stage unit/integration evidence; full-run evidence | **NOT ASSESSED**; stage matrix and execution evidence not yet produced |

## Source classification

- **Normative project semantics:** project taxonomy, contracts and the approved target template.
- **Owner decisions:** audit object, current profile set, five-family scope and release/deployment boundary recorded in `CHALLENGE.md` and `BUILD.md`.
- **Project assumptions:** any unresolved target behavior or truth label; assumptions must be explicit and cannot support an effectiveness pass without validation.
- **External guidance:** OWASP/NIST mappings are informative unless a separate criterion explicitly adopts them; they do not imply certification.
