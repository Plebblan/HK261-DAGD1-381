"""Black-box pipeline contract for same-tenant F1 and cross-tenant F4 reads.

The small local API fixture deliberately has a switch that removes its item
authorization check. This test is intended to pass when the probe and oracle
stages are implemented and wired into the pipeline.
"""

import importlib.util
import json
from pathlib import Path

import pytest

from src.cli import main
from src.store import contracts


def _load_slice_app():
    helper = Path(__file__).resolve().parents[1] / "_slice_app.py"
    spec = importlib.util.spec_from_file_location("f1_f4_slice_app", helper)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize(("flawed", "expected"), [(False, "safe"), (True, "violation")])
def test_pipeline_reports_f1_and_f4_for_item_reads(tmp_path, flawed, expected):
    fixture = _load_slice_app()
    app = fixture.TicketApp(flawed=flawed)
    try:
        original_route = app._route

        def route_with_tenant(method, path, user, body):
            status, payload = original_route(method, path, user, body)
            if method == "GET" and path == "/tickets" and isinstance(payload, list) and user is not None:
                payload = [{**entry, "tenant_id": fixture.USERS[user]["tenant"]} for entry in payload]
            return status, payload

        app._route = route_with_tenant
        inputs = fixture.write_inputs(tmp_path, app.port)
        # Make permission explicit so the test measures object/tenant boundaries,
        # not whether the role is allowed to call the read operation at all.
        with inputs["inventory"].open("a", encoding="utf-8") as stream:
            stream.write(
                "resources:\n"
                "  - name: ticket\n"
                "    id_params: [ticket_id]\n"
                "    operations: [create_ticket, list_tickets, get_ticket]\n"
                "business_rules:\n"
                "  role_operations:\n"
                "    - role: member\n"
                "      operations: [get_ticket]\n"
                "  object_bindings:\n"
                "    - resource: ticket\n"
                "      bound_to: user\n"
                "      owner_field: owner\n"
            )
        runs_root = tmp_path / "runs"

        exit_code = main([
            "run", "--config", str(inputs["config"]), "--openapi", str(inputs["openapi"]),
            "--inventory", str(inputs["inventory"]), "--runs-root", str(runs_root), "--seed-id", "slice-seed",
        ])

        assert exit_code == 0
        run_dirs = [path for path in (runs_root / "slice").iterdir() if path.is_dir()]
        assert len(run_dirs) == 1
        findings_path = run_dirs[0] / "exports" / "findings.jsonl"
        findings = [json.loads(line) for line in findings_path.read_text(encoding="utf-8").splitlines()]
        for finding in findings:
            contracts.validate("finding", finding)

        item_read_findings = [finding for finding in findings if finding["target"]["operation_id"] == "get_ticket"]
        by_family = {finding["family"]: finding for finding in item_read_findings}
        assert {"F1", "F4"} <= by_family.keys()
        assert by_family["F1"]["verdict"] == expected
        assert by_family["F4"]["verdict"] == expected
        assert by_family["F1"]["evidence_family"]["object_id_origin"]
        assert by_family["F1"]["evidence_family"]["nonexistent_id_response"]
        assert by_family["F4"]["evidence_family"]["actor_tenant_id"]
        assert by_family["F4"]["evidence_family"]["object_tenant_id"]
    finally:
        app.close()

