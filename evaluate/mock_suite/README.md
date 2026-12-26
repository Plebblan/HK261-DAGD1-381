# Offline evaluator mock fixture

This fixture has two in-scope catalog flaws and three primary findings:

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
