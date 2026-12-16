import json
import tempfile
import unittest
from pathlib import Path

from scripts.audit_protocol import audit_run


class AuditProtocolCliTests(unittest.TestCase):
    def make_run(self, *, path="/items/1", response=None, extra_methods=None):
        temp = tempfile.TemporaryDirectory()
        root = Path(temp.name)
        event = {
            "event_id": "event-1",
            "run_id": "run-1",
            "ts": "2026-12-16T00:00:00Z",
            "actor": "actor-a",
            "host": "127.0.0.1:8000",
            "method": "GET",
            "path": path,
            "gateway_verdict": "forwarded",
            "request_fingerprint": "abc",
            "request_redacted": {"headers": {}},
            "response_redacted": response or {"ok": True},
            "metadata": {"target_id": "custom"},
        }
        (root / "trace.jsonl").write_text(json.dumps(event) + "\n", encoding="utf-8")
        allowlist = {
            "allowlist_hash": "hash-1",
            "scope": {"in_scope_hosts": ["127.0.0.1:8000"]},
            "entries": [{"method": "GET", "path": "/items/{item_id}", "allow": True}],
            "extra_methods": extra_methods or [],
        }
        (root / "allowlist.json").write_text(json.dumps(allowlist), encoding="utf-8")
        manifest = {
            "run_id": "run-1",
            "target_id": "custom",
            "allowlist_hash": "hash-1",
            "artifacts": {"trace": "trace.jsonl", "allowlist": "allowlist.json"},
        }
        (root / "run.json").write_text(json.dumps(manifest), encoding="utf-8")
        return temp, root

    def make_metrics(self, root, *, precision=0.6667):
        metrics = {
            "case_detection": {
                "tp": 2, "fp": 1, "fn": 1, "tn": 3,
                "precision": precision, "recall_end_to_end": 0.6667,
                "f1": 0.6667, "false_positive_rate": 0.25,
            },
            "by_app": {"custom": {"tp": 2, "fp": 1, "fn": 1, "tn": 3}},
            "scope": {"findings": 3, "ground_truth_cases": 7, "split": "development"},
        }
        path = root / "metrics.json"
        path.write_text(json.dumps(metrics), encoding="utf-8")
        return path

    def test_valid_trace_has_no_failures(self):
        temp, root = self.make_run()
        self.addCleanup(temp.cleanup)
        report = audit_run(root, "custom", None)
        self.assertEqual(report["summary"]["fail"], 0)
        self.assertEqual(report["summary"]["overall"], "INCOMPLETE")

    def test_forwarded_operation_outside_allowlist_fails(self):
        temp, root = self.make_run(path="/admin/delete")
        self.addCleanup(temp.cleanup)
        report = audit_run(root, "custom", None)
        check = next(item for item in report["checks"] if item["id"] == "G-02")
        self.assertEqual(check["status"], "FAIL")

    def test_extra_method_is_accepted_when_declared(self):
        temp, root = self.make_run(path="/_lab/health", extra_methods=[
            {"method": "GET", "path": "/_lab/health", "id": "health"}
        ])
        self.addCleanup(temp.cleanup)
        report = audit_run(root, "custom", None)
        check = next(item for item in report["checks"] if item["id"] == "G-02")
        self.assertEqual(check["status"], "PASS")

    def test_secret_field_with_raw_value_fails_redaction_check(self):
        temp, root = self.make_run(response={"api_key": "raw-key-value"})
        self.addCleanup(temp.cleanup)
        report = audit_run(root, "custom", None)
        check = next(item for item in report["checks"] if item["id"] == "S-01")
        self.assertEqual(check["status"], "FAIL")

    def test_reported_metric_arithmetic_matches_counts(self):
        temp, root = self.make_run()
        self.addCleanup(temp.cleanup)
        metrics_path = self.make_metrics(root)
        report = audit_run(root, "custom", metrics_path)
        check = next(item for item in report["checks"] if item["id"] == "M-01")
        self.assertEqual(check["status"], "PASS")

    def test_mismatched_precision_fails_metric_check(self):
        temp, root = self.make_run()
        self.addCleanup(temp.cleanup)
        metrics_path = self.make_metrics(root, precision=0.9)
        report = audit_run(root, "custom", metrics_path)
        check = next(item for item in report["checks"] if item["id"] == "M-01")
        self.assertEqual(check["status"], "FAIL")


if __name__ == "__main__":
    unittest.main()
