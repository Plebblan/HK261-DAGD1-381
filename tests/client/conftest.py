import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from src.store import Store, StoreWriter


class Target:
    """Scripted HTTP target: each request pops the next (status, headers, body); default 200."""

    def __init__(self):
        self.script = []
        self.requests = []
        handler = self._handler()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def _handler(self):
        target = self

        class Handler(BaseHTTPRequestHandler):
            def _serve(self):
                length = int(self.headers.get("content-length") or 0)
                target.requests.append((self.command, self.path, self.rfile.read(length)))
                status, headers, body = target.script.pop(0) if target.script else (200, {}, {"ok": True})
                payload = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("content-type", "application/json")
                for name, value in headers.items():
                    self.send_header(name, value)
                self.send_header("content-length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            do_GET = do_POST = do_DELETE = do_PUT = _serve

            def log_message(self, *args):
                pass

        return Handler

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def target():
    server = Target()
    yield server
    server.close()


@pytest.fixture
def evidence(tmp_path):
    store = Store(tmp_path / "evidence.db")
    store.create_run(run_id="r-1", target="t", seed_id="seed")
    writer = StoreWriter(store, run_id="r-1")
    yield store, writer
    try:
        writer.close()
    except Exception:
        pass
    store.close()
