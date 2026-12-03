# Test suite template

Start from [test_suite.template.json](test_suite.template.json); validate authored JSON against [test_suite.schema.json](test_suite.schema.json). `test_suite.template.json` describes one app run, its source truth, artifact destinations, and the result fields stored per case.

## Result fields

- `result.status`: `NOT_RUN`, `PASS`, `FAIL`, `ERROR`, `INCONCLUSIVE`, or `REVIEW`.
- `result.observed_status`, `result.finding`, and `result.evidence`: execution outcome and evidence references. Keep secrets redacted.
- `result.human_review`: whether review is required and the reviewer’s status, decision, and note.
- `outputs`: the JSONL execution record, metrics JSON, app-specific HTML report, and persistent negative review queue.

Use one run ID for all artifacts, with a separate results directory for each app:

```text
runs/<run_id>/results/<app>/execution.jsonl
evaluate/results/<run_id>/<app>/metrics.json
evaluate/results/<run_id>/<app>/report.html
evaluate/results/<run_id>/<app>/negative_review.jsonl
```

The negative review queue is append-preserving: rerendering a report adds newly seen review items without replacing the reviewer’s existing status or notes. The queue is JSONL so each case can be handled independently and re-ingested by tooling.

For full setup and scoring commands, see [../README.md](../README.md).
