# Profile: ShopFlow

**Status:** Starting profile; template approval required.

- **Domain:** Multi-merchant e-commerce back office.
- **Actors/workflows described by proposal:** customer, staff and merchant admin; orders, coupons, refunds and fulfillment.
- **Repository inputs:** `inventory/shopflow/inventory.yaml`, `config/shopflow/gateway.yaml`, `lab-apps/custom_1/docs/shopflow/openapi_shopflow.json`, `lab-apps/custom_1/docs/shopflow/access_policy_shopflow.yaml`, `lab-apps/custom_1/docs/shopflow/business_state_graph_shopflow.yaml`, `lab-apps/custom_1/docs/shopflow/flaw_catalog_shopflow.yaml`, `lab-apps/custom_1/cyber-range/seed/objects_custom.json`, and `lab-apps/custom_1/cyber-range/ground_truth/ground_truth.yaml` (shared custom_1 artifacts; verify app-specific filtering).
- **Candidate families:** F1–F5 where supported by reviewed model and evidence.
- **Known limits:** target policy/flaw catalog artifacts contain draft/unverified statuses in the repository; the evaluation docs describe an app-correlated split. Do not claim independent within-target holdout unless the split design supports it.
- **Required before approval:** confirm current artifact statuses, ground-truth custody/split, seed isolation, per-family denominator and metric thresholds.
