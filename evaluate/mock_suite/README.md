# Offline evaluator mock fixture

The base fixture has two in-scope catalog flaws and three primary findings:

- Two repeated order findings correctly violate the owner-only rule. They count
  twice for precision, but the same flaw ID counts once for recall.
- One post finding has no matching flaw in the catalog and counts as incorrect.
- The admin-video flaw is enabled by the static crAPI catalog but has no finding,
  so it is a recall miss.

Run the mock without network access or PyYAML:

```bash
python3 evaluate/trace_run.py \
  --run-dir evaluate/mock_suite/run \
  --catalog evaluate/mock_suite/catalog.json \
  --policy evaluate/mock_suite/policy.json \
  --history evaluate/mock_suite/results/offline_findings_history.jsonl \
  --metrics-root evaluate/mock_suite/results
```

Expected metrics: precision `2/3` (`0.6667`), recall `1/2` (`0.5`), and F1
`0.5714`. Outputs are retained under `run/exports/` and
`results/crapi/{precision,recall,f1}/`.

Both fixtures' `findings.jsonl` and `events.jsonl` include the required fields
from the frozen Finding 1.0.1 and Event 1.0.2 contracts in
`docs/Contracts/finding.schema.json` and `docs/Contracts/event.schema.json`.
The reconstructed test is a separate offline artifact derived from those
contract-shaped records; it is not itself a Finding record.

## Tenant-aware ShopFlow fixture

The `tenant/` fixture includes actor and object tenant metadata and uses the
ShopFlow `Staff` order policy:

- Two cross-tenant Staff findings are correct. The response exposes the
  `tenant-acme-shop` order to an actor from `tenant-globex-shop`.
- One same-tenant Staff finding is incorrect. The policy allows Staff to read
  same-tenant non-owner orders.
- The repeated cross-tenant finding counts twice for precision and once for
  recall.

Run it with:

```bash
python3 evaluate/trace_run.py \
  --run-dir evaluate/mock_suite/tenant/run \
  --catalog evaluate/mock_suite/tenant/catalog.json \
  --policy evaluate/mock_suite/tenant/policy.json \
  --history evaluate/mock_suite/tenant/results/offline_findings_history.jsonl \
  --metrics-root evaluate/mock_suite/tenant/results
```

The report is `tenant/run/exports/evaluation.json`; the reconstructed
cross-tenant test is `tenant/run/exports/reconstructed_test.json`. Metrics are
precision `2/3` (`0.6667`), recall `1/1` (`1.0`), and F1 `0.8`, under
`tenant/results/shopflow/{precision,recall,f1}/`.
