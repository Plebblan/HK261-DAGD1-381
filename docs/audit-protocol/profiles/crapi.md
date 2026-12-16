# Profile: crAPI

**Status:** Starting profile; template approval required.

- **Domain:** Vehicle-owner and microservice API benchmark.
- **Repository inputs:** `config/crAPI/gateway.yaml`, `lab-apps/crAPI/docs/openapi-spec/crapi-openapi-spec.json`, `lab-apps/crAPI/docs/access_policy.yaml`, `lab-apps/crAPI/docs/business_state_graph.yaml`, `lab-apps/crAPI/docs/flaw_catalog.yaml`, and `lab-apps/crAPI/cyber-range/seeds/crapi_seed.json`.
- **Candidate families:** F1–F5 only where reviewed policy/state rules and cases exist.
- **Known gap:** no `config/crAPI/inventory.yaml` exists in the current repository tree. Do not treat absent actor/policy detail as an implicit deny or pass.
- **Required before approval:** review actor/session data and policy completeness; confirm the seed and reset/fresh-object handling; enumerate test cases and evidence; confirm evaluator-only labels and authorization.
