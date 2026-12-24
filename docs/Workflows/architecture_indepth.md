# Architecture In-Depth: Module Details (v0.18)

Companion to `Architecture.md` (current design, kept clean), `decisions.md` (decisions, problems, open questions, rationale) and `workflow.md` (stage semantics, oracle rules). This file is the index of the module details; the pages are in `Architecture/`. Tags and status values are the same as in part 1. `docs/Taxonomy/families.yaml` is frozen and is the base every contract here must satisfy (DR32). Evidence labels [P] paper, [S] specification, [C] case, [A] assumption, [T] team decision are defined in `workflow.md`.

**How to use it.** Find the module or section number below and open its page. "In-depth §10.2" or "`architecture_indepth.md` §10.2" anywhere in the repository means the row §10.2 below; so does a § without a document name on the module pages. Never renumber a section or reuse a number.

## Modules

One folder per module, named as in `src/`.

| § | Module | Page |
|---|---|---|
| 1 | `common` | [common/](Architecture/common/README.md) |
| 2 | `store` | [store/](Architecture/store/README.md) |
| 3 | `spec/loader` | [spec/loader.md](Architecture/spec/loader.md) |
| 3 | `allowlist` | [allowlist/](Architecture/allowlist/README.md) |
| 4 | `gateway` | [gateway/](Architecture/gateway/README.md) |
| 5.1 | `proxy/normalizer` | [proxy/](Architecture/proxy/README.md) |
| 5.2, 5.3 | `client`, TLS | [client/](Architecture/client/README.md) |
| 5.4 | runtime egress guard | [client/egress-guard.md](Architecture/client/egress-guard.md) |
| 5.5 | `session` | [session/](Architecture/session/README.md) |
| 6 | `inventory` | [inventory/](Architecture/inventory/README.md) |
| 7 | `ingest` (S1) | [ingest/](Architecture/ingest/README.md) |
| 8 | `spec/analyzer` (S2) | [spec/analyzer.md](Architecture/spec/analyzer.md) |
| 9 | `model` (S6) | [model/](Architecture/model/README.md) |
| 10.1 | `planting` (S4) | [planting/](Architecture/planting/README.md) |
| 10.2 | `inference` (S5) | [inference/](Architecture/inference/README.md) |
| 10.3 | `probes` (S7) | [probes/](Architecture/probes/README.md) |
| 10.4 | `oracle` (S8) | [oracle/](Architecture/oracle/README.md) |
| 10.5 | `capture`, the optional crawler (S1b) | [capture/](Architecture/capture/README.md) |
| 10.6 | `control`: review queue, replay files | [control/](Architecture/control/README.md) |
| 11, 11.1 | `pipeline`: stage registry, run lifecycle, stage interface | [pipeline/](Architecture/pipeline/README.md) |
| 11.2 | run control: kill switch and throttle | [pipeline/run-control.md](Architecture/pipeline/run-control.md) |
| 11.3 | entry point (`src/cli.py`) | [pipeline/entry-point.md](Architecture/pipeline/entry-point.md) |

## Across modules

| § | Topic | Page |
|---|---|---|
| 10, 10.0 | rules shared by `planting`, `inference`, `probes` and `oracle`; send policy; request synthesis (`synth`) | [testing-core.md](Architecture/testing-core.md) |
| 12 | configuration reference | [configuration.md](Architecture/configuration.md) |
| 13 | lab side (not part of the system) | [lab-side.md](Architecture/lab-side.md) |
| 14 | boundary tests | [boundary-tests.md](Architecture/boundary-tests.md) |
| 15 | planning | retired 2026-12-24 (owner); last text in this file at commit `abc1112` |
