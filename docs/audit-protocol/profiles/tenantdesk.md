# Profile: TenantDesk

**Status:** Starting profile; template approval required.

- **Domain:** Multi-tenant helpdesk and document management.
- **Actors/workflows described by proposal:** member, agent and admin; ticket lifecycle and document review/publication.
- **Repository inputs:** `inventory/tenantdesk/inventory.yaml`, `config/tenantdesk/gateway.yaml`, `lab-apps/custom_1/docs/tenantdesk/openapi_tenantdesk.json`, `lab-apps/custom_1/docs/tenantdesk/access_policy_tenantdesk.yaml`, `lab-apps/custom_1/docs/tenantdesk/business_state_graph_tenantdesk.yaml`, `lab-apps/custom_1/docs/tenantdesk/flaw_catalog_tenantdesk.yaml`, `lab-apps/custom_1/cyber-range/seed/objects_custom.json`, and `lab-apps/custom_1/cyber-range/ground_truth/ground_truth.yaml` (shared custom_1 artifacts; verify app-specific filtering).
- **Candidate families:** F1–F5 where supported by reviewed model and evidence.
- **Known limits:** target policy/flaw catalog artifacts require status/review verification; the evaluation docs describe an app-correlated split. Do not claim within-target held-out generalization from an app-correlated split.
- **Required before approval:** confirm normative policy, app-specific ground-truth quality, seed and replay state, applicable case inventory, metrics and thresholds.
