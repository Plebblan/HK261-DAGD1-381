import importlib.util
import sys
from pathlib import Path

RUNTRACE_PATH = Path(__file__).resolve().parents[1] / "lab-apps/custom/app/runtrace.py"
SPEC = importlib.util.spec_from_file_location("custom_runtrace", RUNTRACE_PATH)
RUNTRACE = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
sys.modules[SPEC.name] = RUNTRACE
SPEC.loader.exec_module(RUNTRACE)


def test_runtrace_sends_steps_in_order_without_proxy_run_metadata(tmp_path, monkeypatch):
    class FakeProxyClient:
        instance = None

        def __init__(self, **options):
            self.options = options
            self.run_id = options["run_id"]
            self.dry_run = False
            self.actor_registry = {
                "customer_a": {"Email": "customer@example.test", "Password": "synthetic-password"},
            }
            self.requests = []
            type(self).instance = self

        def issue_token(self, actor, email, password, run_id, *, sequence_id, step_idx, workflow_id, interaction):
            self.requests.append({
                "method": "POST", "path": "/__lab/auth/token", "actor": actor,
                "run_id": run_id, "sequence_id": sequence_id, "step_idx": step_idx,
            })
            return "test-token"

        def send(self, **request):
            self.requests.append(request)
            return {"status_code": 200, "response": {"ok": True}}

        @staticmethod
        def redact(value):
            return value

        def close(self):
            pass

    monkeypatch.setattr(RUNTRACE, "RunTraceClient", FakeProxyClient)
    monkeypatch.delenv("RUNTRACE_RUN_ID", raising=False)
    scenario = [
        {"id": "login", "dsl": "login", "actor": "customer_a"},
        {"id": "first", "dsl": "request", "actor": "customer_a", "method": "GET", "path": "/first"},
        {"id": "second", "dsl": "request", "actor": "customer_a", "method": "GET", "path": "/second"},
    ]

    RUNTRACE.run_trace(
        scenario,
        evidence_out=str(tmp_path / "runtrace.json"),
        target_url="http://127.0.0.1:8000",
        burp_proxy_url="http://127.0.0.1:8080",
    )

    proxy = FakeProxyClient.instance
    assert proxy.options["base_url"] == "http://127.0.0.1:8000"
    assert proxy.options["proxy_url"] == "http://127.0.0.1:8080"
    assert proxy.options["direct_proxy"] is True
    assert [request["path"] for request in proxy.requests] == [
        "/__lab/auth/token", "/first", "/second",
    ]
    assert [request["step_idx"] for request in proxy.requests] == [0, 1, 2]
    assert len({request["run_id"] for request in proxy.requests}) == 1
    assert (tmp_path / "runtrace.json").is_file()
