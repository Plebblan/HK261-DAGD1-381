import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from recorder.client import SafetyGateway


class _CaptureHandler(BaseHTTPRequestHandler):
    requests = []

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        type(self).requests.append({
            "method": self.command,
            "target": self.path,
            "host": self.headers.get("Host"),
            "run_id": self.headers.get("X-Lab-Run-Id"),
            "body": json.loads(body),
        })
        response = b'{"ok":true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)

    def log_message(self, *_args):
        pass


def test_runtrace_client_uses_builtin_proxy_support_for_burp(tmp_path):
    _CaptureHandler.requests = []
    listener = ThreadingHTTPServer(("127.0.0.1", 0), _CaptureHandler)
    thread = threading.Thread(target=listener.serve_forever, daemon=True)
    thread.start()
    target_url = "http://127.0.0.1:8000"
    client = SafetyGateway(
        base_url=target_url,
        proxy_url=f"http://127.0.0.1:{listener.server_port}",
        direct_proxy=True,
        rso_path=tmp_path / "missing-rso.yaml",
        run_id="run-burp-test",
    )
    try:
        result = client.send(
            actor="customer_a",
            method="POST",
            path="/api/items",
            params={"q": "a b"},
            json_body={"name": "sample"},
            run_id="run-burp-test",
            sequence_id="sequence-1",
            workflow_id="workflow-1",
            step_idx=3,
        )
    finally:
        client.close()
        listener.shutdown()
        listener.server_close()
        thread.join(timeout=2)

    assert result.status_code == 200
    assert result.response == {"ok": True}
    assert _CaptureHandler.requests == [{
        "method": "POST",
        "target": f"{target_url}/api/items?q=a+b",
        "host": "127.0.0.1:8000",
        "run_id": "run-burp-test",
        "body": {"name": "sample"},
    }]


@pytest.mark.parametrize(
    ("target_url", "burp_proxy_url"),
    [
        ("https://127.0.0.1:8000", "http://127.0.0.1:8080"),
        ("http://example.test:8000", "http://127.0.0.1:8080"),
        ("http://127.0.0.1:8000", "http://example.test:8080"),
    ],
)
def test_direct_proxy_mode_rejects_non_loopback_or_https_urls(target_url, burp_proxy_url, tmp_path):
    with pytest.raises(ValueError):
        SafetyGateway(
            base_url=target_url,
            proxy_url=burp_proxy_url,
            direct_proxy=True,
            rso_path=tmp_path / "missing-rso.yaml",
        )
