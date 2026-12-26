"""The capture script sends clean, permitted traffic, and all of it through the given proxy."""
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from recorder import runtrace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lab-apps"))
from custom_1 import shopflow, tenantdesk  # noqa: E402

APPS = {"shopflow": shopflow, "tenantdesk": tenantdesk}


@pytest.fixture
def proxy():
    """A recording forward proxy that answers from an in-process app, so nothing leaves the test."""
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def handle_request(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            reply = server.app.request(self.command, self.path, content=body, headers=dict(self.headers))
            seen.append((self.command, self.path, dict(self.headers), reply.status_code))
            self.send_response(reply.status_code)
            self.send_header("Content-Length", str(len(reply.content)))
            self.end_headers()
            self.wfile.write(reply.content)

        do_GET = do_POST = do_PUT = do_PATCH = handle_request

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.seen = seen
    server.url = f"http://127.0.0.1:{server.server_port}"
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server
    server.shutdown()
    server.server_close()


@pytest.mark.parametrize("flaws", [set(), None], ids=["flaws-off", "flaws-on"])
@pytest.mark.parametrize("app", APPS)
def test_sequence_is_clean_and_repeatable(app, flaws, proxy):
    proxy.app = TestClient(APPS[app].create_app(flaws))
    client = runtrace.Client(runtrace.TARGETS[app], proxy.url)
    runtrace.SEQUENCES[app](client)
    runtrace.SEQUENCES[app](client)

    assert client.count == len(proxy.seen) > 0
    for _, url, headers, status in proxy.seen:
        assert url.startswith(runtrace.TARGETS[app] + "/")
        assert status < 300
        assert not any(name.lower().startswith("x-") for name in headers)


def test_loopback_bypass_settings_do_not_skip_the_proxy(proxy, monkeypatch):
    monkeypatch.setenv("no_proxy", "127.0.0.1,localhost")
    proxy.app = TestClient(shopflow.create_app(set()))
    client = runtrace.Client(runtrace.TARGETS["shopflow"], proxy.url)
    client.send("POST", "/auth/login", {"username": "cathy", "password": "pw-cathy"})
    assert len(proxy.seen) == 1


def test_refused_request_stops_the_run(proxy):
    proxy.app = TestClient(shopflow.create_app(set()))
    client = runtrace.Client(runtrace.TARGETS["shopflow"], proxy.url)
    with pytest.raises(SystemExit, match="POST /auth/login -> 401"):
        client.send("POST", "/auth/login", {"username": "cathy", "password": "wrong"})
