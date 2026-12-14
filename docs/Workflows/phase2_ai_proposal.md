# Phase 2 Proposal: AI Assistance (v0.1)

**Status:** proposed for Phase 2 (owner, 2026-12-14). Nothing here is built or required in Phase 1. Recorded as DR42 in `decisions.md`; deferred items in `decisions.md` §1.1 point here.
**Scope:** two AI applications, **A1** (business document → inventory candidates) and **A5** (sequence planner/ranker), and the rule that governs both. Other applications that were considered are listed in §6.
**Evidence labels:** as in `decisions.md` ([P] paper, [S] specification, [C] case, [T] team decision, [A] assumption). "Preprint" means no peer-reviewed venue was found when checked (2026-12-14).

---

## 1. Governing rule: AI proposes before the run, deterministic code decides during it

Every model output (LLM or other ML):

| Property | Rule |
|---|---|
| Type | Uses the schema of the artifact it stands in for (inventory, plan). No free-text artifact enters the pipeline. |
| Provenance | `{origin: llm, model, prompt_id, prompt_sha256, input_sha256[], params, created_at}` on the artifact or each element. |
| Authority | A1 output is a **candidate** until a human reviews it. A5 output only **orders and selects** work; it never sets an expectation or a verdict. |
| Freeze point | Before S7. Outputs are hashed and recorded in the run record, like `model_vN`. |
| Oracle | S8 never calls a model; `families.yaml` D6 verdict rules are unchanged. |
| Network | Model calls go through the egress guard under an `llm` class (Q-16), allowed only in the stages S0 and S6b below. |

This replaces, for Phase 2, the Phase 1 wording "No LLM runs during a test run" (`workflow.md` §1) with "no model call during S7–S8; model outputs are frozen artifacts". Phase 1 is unchanged.

Evidence:
- [P] Vatsa, Hall, Eiers, *Exploring LLMs for Access Control Policy Synthesis and Summarization* (preprint 2025): on 580 AWS policies, reasoning models rebuilt policies with 86–94 % semantic equivalence, but predicted allow/deny for requests with only 59–68 % accuracy; non-reasoning models often produced over-permissive policies; the authors recommend verifying LLM policies rather than trusting them. → a model may write candidate rules; it should not apply them.
- [P] Xiong, Zhang, *Sifting the Noise* (preprint 2026): the best LLM agent filtering SAST alerts dismissed 22 % of true vulnerabilities; the authors call agents unsuitable for automatic suppression. → no model-made verdicts.
- [P] Dharmaadi et al., *BACFuzz* (preprint 2025): the LLM only chooses which parameters to mutate; the broken-access-control oracle is deterministic (SQL instrumentation); 16 of 17 known cases and 26 new ones on 20 PHP apps. → working example of this split in the same problem area.
- [T] Project description, Gap 2 (unconstrained LLM testing hallucinates and lacks deterministic safety guarantees); RQ3 (deterministic oracles).

---

## 2. A1: Business document → inventory candidates

**Purpose.** Write the optional `business_rules` of `inventory.yaml` (DR31) from business documents or a tester's prompt, so the tester reviews rules instead of writing them.

**Stage.** New offline stage **S0 assist**: no traffic to the target; `llm` egress only; off by default.

```
business docs / prompt ─┐
OpenAPI document ───────┼─▶ S0 assist (LLM) ─▶ inventory.candidates.yaml ─▶ review ─▶ inventory.yaml
analyzer outputs (S2) ──┘                                              (promote / edit / reject, logged)
```

**Rules.**
1. **Separate file.** Output goes to `config/<target>/inventory.candidates.yaml`, same schema as `inventory.yaml` plus a required `provenance` per element. The inventory loader never reads the candidates file.
2. **Grounded.** Every element quotes its source (`doc_sha256`, quoted span, locator). The validator drops elements without a quote and elements whose names do not resolve to the spec.
3. **Keys a model may not propose:** `hosts` and scope, `actors.sessions` and credentials, any `exhaustive: true`, `safe_status_overrides`. Reason: scope and credentials are safety-critical; closed-world flags and overrides create denies or hide flaws, and a wrong deny becomes a false F2/F3 violation. [P] Vatsa et al. (permissive and silent drift).
4. **Promotion.** A promoted element enters `model_vN` like a hand-written one (`source: inventory`, `status: human_confirmed`), so the closed vocabularies of the 1.0.0 contracts do not change (DR41). The run record gets two optional fields, `hints_origin` (`none | human | llm_reviewed | mixed`) and `candidates_sha256`: a MINOR change (`run-1.1.0`).
5. **Leakage.** Same rule as DR31: documents given to the model for lab apps never mention planted flaws. Public apps (crAPI, VAmPI, Juice Shop) are widely written up, so a model may already "know" their flaws; results there are reported as possibly contaminated, and A1 claims rest on apps the model cannot have seen. [P] Sainz et al., Findings of EMNLP 2023 (contamination must be measured per benchmark).

**Evidence for feasibility.**
- [P] Lawal, Zhao, Rios, Krishnan, Ferraiolo, IEEE TPS-ISA 2024 (UTSA with NIST): LLMs extract access-control policies from natural-language text; better accuracy than manual and earlier NLP approaches (abstract; figures not checked).
- [P] Kim et al., RESTGPT, ICSE-NIER 2024: rules extracted from OpenAPI descriptions at 97 % precision and 92 % recall.
- [P] Vatsa et al. 2025 (above): good synthesis by reasoning models, with the failure modes rule 3 guards against.

**Measured by.** Element precision and recall of candidates against an inventory written by a team member blind to the ground truth; reviewer minutes per accepted element; finding precision and `needs_review` rate for runs with `hints_origin` = `none`, `human`, `llm_reviewed`. [A] Based on the assumption that quoted spans make review faster; this is tested by the reviewer-minutes measure.

**Depends on.** The `inventory.yaml` schema (proposal INV-1 to INV-5 in `reviews/ai-assist-and-inventory-proposal.md`, pending ruling).

---

## 3. A5: Sequence planner/ranker (RQ2)

**Purpose.** Under a request budget, choose which probe sequences S7 runs and in what order, to raise valid findings per request (project hypothesis: ≥ 20 % precision@budget or ≥ 25 % lower triage time than the best baseline).

**Stage.** New stage **S6b plan**, between S6 and S7. Traffic-free toward the target.

| | |
|---|---|
| Inputs | `model_vN`, the candidate sequences S7 would otherwise enumerate (family × template × resource × actor pair), finding history and triage feedback of earlier runs |
| Output | `plan_vN`: an ordered, budgeted subset of candidate sequences; each with objective, precondition, expected evidence, budget and reason code (project KPI for Phase 2) |
| Action space | Only sequences S7 can already build from the DSL (create, login, read, update, delete, replay, switch-actor, assert); no free requests, no payloads outside the templates, no out-of-allowlist requests (project description, task 3) |
| Adaptivity | Re-plans only between probe batches, writing `plan_vN+1`; every plan is hashed into the run record |
| Fallback | Without a planner, S7 runs the deterministic template order (Phase 1 behaviour) |

**Two rankers, so the ablation can separate "learning helps" from "an LLM helps".**
1. **ML ranker** (no LLM): a contextual bandit or learning-to-rank model over sequence features (family, expectation tag and tier, resource type, actor-pair kind, past verdicts for the same operation), rewarded by oracle verdicts.
2. **LLM ranker:** prompted with evidence objects from `model_vN` (not endpoint names alone, project description task 3), outputs a ranked list in the plan schema.

**Evidence.**
- [P] Kim, Sinha, Orso, ARAT-RL, ASE 2023: reinforcement learning that prioritises operations and parameters beat existing REST testing tools on coverage and failures found.
- [P] Kim, Stennett, Sinha, Orso, AutoRestTest, ICSE 2025: multi-agent RL with LLM-generated inputs; ablation shows each part contributes.
- [P] Meng et al., ChatAFL, NDSS 2024: LLM-guided choice of next messages in stateful protocol fuzzing covered 47.6 % more state transitions than AFLNet.
- **Gap:** all three optimise coverage or server errors, not authorization verdicts. [A] Based on the assumption that a ranker rewarded by oracle verdicts transfers to authorization flaws; this is what RQ2 tests.

**Measured by.** precision@budget, recall per family on planted cases, requests per valid finding, token and time cost; arms: template order, ML ranker, LLM ranker; ≥ 10 seeds (project description, Phase 2 task 7).

---

## 4. Architecture impact (Phase 2 only)

| Change | Modules | Contract impact |
|---|---|---|
| S0 assist stage (A1) | new `assist`; `egress_guard` (`llm` class, Q-16); `pipeline` (optional stage) | none |
| Candidate review flow | file-based like DR29; review queue gains an `inventory_candidate` item kind | review queue is provisional 0.x |
| S6b plan stage (A5) | new `planner`; `probes` reads `plan_vN` when present; `pipeline`; `store` (`plan_versions`) | `run.json` MINOR: `plan_sha256`, `planner` block |
| Run record | `pipeline` | `run.json` MINOR: `hints_origin`, `candidates_sha256` |

Unchanged: S1–S6, S8 oracle, D6 verdicts, `event-1.0.0`, `finding-1.0.0`, `vocab-1.0.0`.

---

## 5. Open items

| ID | Item |
|---|---|
| AIP-1 | Which model(s) and whether a local model is required for reproducibility (model versions change behind hosted APIs) |
| AIP-2 | Who writes business documents for the custom lab apps, blind to planted cases |
| AIP-3 | Reward definition for A5 when the verdict is `needs_review` |

---

## 6. Considered, not adopted (2026-12-14)

From `reviews/ai-assist-and-inventory-proposal.md` §3: A2 semantic labelling of spec fields, A3 LLM-proposed F5 invariants, A4 LLM planting values, A6 triage assistant, A8 LLM-guided crawling. Not adopted for now; can be revisited. Rejected outright: a model as the oracle (§1 evidence).

---

## 7. Sources

- Vatsa, Hall, Eiers (preprint 2025) — https://arxiv.org/html/2510.20692v1
- Xiong, Zhang (preprint 2026) — https://arxiv.org/html/2601.22952v1
- Dharmaadi et al., BACFuzz (preprint 2025) — https://arxiv.org/html/2507.15984v1
- Lawal et al., IEEE TPS-ISA 2024 — https://csrc.nist.gov/pubs/conference/2025/01/16/translating-natural-language-specifications/final
- Kim et al., RESTGPT, ICSE-NIER 2024 — https://arxiv.org/abs/2312.00894
- Kim, Sinha, Orso, ARAT-RL, ASE 2023 — https://arxiv.org/abs/2309.04583
- Kim, Stennett, Sinha, Orso, AutoRestTest, ICSE 2025 — https://arxiv.org/abs/2411.07098
- Meng et al., ChatAFL, NDSS 2024 — https://www.ndss-symposium.org/ndss-paper/large-language-model-guided-protocol-fuzzing/
- Sainz et al., Findings of EMNLP 2023 — https://aclanthology.org/2023.findings-emnlp.722
