from __future__ import annotations

import json
import sys
import tempfile
import unittest
from argparse import Namespace
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[2]
EVALUATE = ROOT / "evaluate"
sys.path.insert(0, str(EVALUATE))
sys.path.insert(0, str(EVALUATE / "adapters"))
sys.path.insert(0, str(ROOT / "lab-apps/custom_1/cyber-range/scripts"))

import aggregate_metrics
import build_ground_truth
import build_suite_ground_truth
import evaluate_suite
import infer_app_truth


class SuiteEvaluationTests(unittest.TestCase):
    def test_flag_defaults_are_all_for_runtime_adapters(self) -> None:
        args = Namespace(enabled_flags=None, run_metadata=None)
        self.assertEqual(build_ground_truth.discover_flags(args, None), (["ALL"], "default_all"))
        self.assertEqual(infer_app_truth.get_flags(args, None, "custom"), (["ALL"], "default_all"))
        self.assertEqual(infer_app_truth.get_flags(args, None, "crapi"), (None, "static_catalog_no_flags"))

    def test_suite_truth_uses_canonical_labels_and_provisional_labels(self) -> None:
        suite = {
            "suite_id": "hybrid-test",
            "application": {"adapter": "tenantdesk"},
            "cases": [
                {
                    "test_id": "TD-01",
                    "family": "F1",
                    "expected": {"ground_truth": "SAFE"},
                },
                {
                    "test_id": "AUTHZ-101",
                    "family": "F1",
                    "expected": {"ground_truth": "VULNERABLE"},
                },
                {
                    "test_id": "new-case",
                    "family": "F4",
                    "expected": {"ground_truth": "SAFE"},
                },
            ],
        }

        rows, manifest = build_suite_ground_truth.build_truth(suite)

        self.assertEqual(manifest["enabled_flaws"], "ALL")
        self.assertEqual(manifest["duplicate_suite_cases_collapsed"], 1)
        self.assertEqual(len(rows), 2)
        known = next(row for row in rows if row["flaw_id"] == "TD-01")
        self.assertEqual(known["case_id"], "AUTHZ-101")
        self.assertEqual(known["label"], "positive")
        self.assertTrue(known["label_conflict"])
        self.assertEqual(known["suite_test_ids"], ["AUTHZ-101", "TD-01"])
        normalized = evaluate_suite.canonicalize_observations(
            [{"case_id": "TD-01"}], [known], False, "tenantdesk",
        )
        self.assertEqual(normalized[0]["app"], "tenantdesk")
        self.assertEqual(normalized[0]["case_id"], "AUTHZ-101")
        provisional = next(row for row in rows if row["case_id"] == "new-case")
        self.assertEqual(provisional["label"], "negative")
        self.assertEqual(provisional["ground_truth_source"], "test_suite_provisional")
        self.assertTrue(provisional["requires_human_review"])

    def test_mock_suites_represent_the_catalog_inventory_once(self) -> None:
        expected = {"custom": 30, "crapi": 9, "tenantdesk": 17, "shopflow": 14}
        total = 0
        for app, flaw_count in expected.items():
            suite_path = EVALUATE / "mock_suites" / app / "suite.json"
            suite = build_suite_ground_truth.load_document(suite_path)
            rows, _ = build_suite_ground_truth.build_truth(suite)
            planted = sum(row["label"] == "positive" for row in rows)
            self.assertEqual(planted, flaw_count, app)
            total += planted
        self.assertEqual(total, 70)

    def test_history_uses_latest_outcome_without_inflating_catalog_count(self) -> None:
        history = [
            {"record_type": "case_evaluation", "app": "tenantdesk", "flaw_id": "TD-01", "case_id": "AUTHZ-101", "outcome": "TP", "run_id": "run-1"},
            {"record_type": "case_evaluation", "app": "tenantdesk", "flaw_id": "TD-01", "case_id": "AUTHZ-101", "outcome": "FN", "run_id": "run-2"},
            {"record_type": "run_evaluation", "app": "tenantdesk", "run_id": "run-1"},
            {"record_type": "run_evaluation", "app": "tenantdesk", "run_id": "run-2"},
        ]

        summary = aggregate_metrics.aggregate(history)

        self.assertEqual(summary["catalog_flaw_counts"]["total"], 70)
        self.assertEqual(summary["evaluation_history"]["repeated_flaw_count"], 1)
        self.assertEqual(summary["latest_case_outcomes"]["fn"], 1)
        self.assertEqual(summary["latest_case_outcomes"]["tp"], 0)
        self.assertEqual(summary["latest_case_outcomes"]["evaluated_cases_by_app"]["tenantdesk"], 1)

    def test_evaluate_suite_records_case_and_aggregate(self) -> None:
        suite = {
            "suite_id": "one-known-case",
            "application": {"adapter": "tenantdesk"},
            "cases": [
                {
                    "test_id": "TD-01",
                    "family": "F1",
                    "expected": {"ground_truth": "VULNERABLE", "flag_state": "ENABLED"},
                    "result": {"finding": True, "evidence": {}},
                },
                {
                    "test_id": "new-case",
                    "family": "F4",
                    "expected": {"ground_truth": "UNKNOWN"},
                    "result": {"finding": True, "evidence": {}},
                },
            ],
        }
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            suite_path = temp / "suite.json"
            suite_path.write_text(json.dumps(suite), encoding="utf-8")
            history_path = temp / "history.jsonl"
            summary_path = temp / "summary.json"
            out_dir = temp / "result"
            command = [
                sys.executable,
                str(EVALUATE / "evaluate_suite.py"),
                "--suite", str(suite_path),
                "--run-id", "focused-test-run",
                "--out-dir", str(out_dir),
                "--history", str(history_path),
                "--summary", str(summary_path),
            ]

            result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)

            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
            metrics = json.loads((out_dir / "metrics.json").read_text(encoding="utf-8"))
            summary = json.loads(summary_path.read_text(encoding="utf-8"))
            history = [json.loads(line) for line in history_path.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(metrics["case_detection"]["tp"], 1)
            self.assertEqual(metrics["scope"]["unknown_ground_truth_cases"], 1)
            self.assertEqual(metrics["scope"]["unknown_findings_excluded"], 1)
            case_history = [row for row in history if row["record_type"] == "case_evaluation"]
            self.assertEqual(len(case_history), 2)
            self.assertEqual(sum(row["outcome"] == "UNSCORED" for row in case_history), 1)
            self.assertEqual(summary["catalog_flaw_counts"]["total"], 70)
            self.assertEqual(summary["latest_case_outcomes"]["tp"], 1)
            self.assertEqual(summary["latest_case_outcomes"]["unscored"], 1)


if __name__ == "__main__":
    unittest.main()
