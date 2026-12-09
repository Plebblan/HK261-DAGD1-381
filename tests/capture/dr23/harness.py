"""Loopback-only HTTP targets for DR23 scope and redirect behavior tests."""

from __future__ import annotations

import threading
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit


@dataclass(frozen=True)
class RequestRecord:
    method: str
    path: str
    host: str
    headers: dict[str, str]


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class LoopbackHarness:
    def __init__(self) -> None:
        self.in_scope_hits: list[RequestRecord] = []
        self._foreign_hits: list[RequestRecord] = []
        self._lock = threading.Lock()
        self._scope_server = self._make_server(foreign=False)
        self._foreign_server = self._make_server(foreign=True)
        self._threads = [
            threading.Thread(target=server.serve_forever, daemon=True)
            for server in (self._scope_server, self._foreign_server)
        ]
        for thread in self._threads:
            thread.start()

    def _make_server(self, *, foreign: bool) -> _Server:
        harness = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _record(self) -> None:
                record = RequestRecord(
                    self.command,
                    self.path,
                    self.headers.get("Host", ""),
                    {key.lower(): value for key, value in self.headers.items()},
                )
                with harness._lock:
                    (harness._foreign_hits if foreign else harness.in_scope_hits).append(record)

            def do_GET(self) -> None:
                self._record()
                parsed = urlsplit(self.path)
                path = parsed.path
                if foreign:
                    self._reply(200, b"foreign server reached", {"Content-Type": "text/plain"})
                    return
                redirects = {
                    "/to-foreign-host": (302, f"http://localhost:{harness.scope_port}/foreign-hit"),
                    "/to-foreign-port": (302, f"http://127.0.0.1:{harness.foreign_port}/foreign-hit"),
                    "/to-scope": (302, "/landing"),
                    "/chain-one": (302, "/chain-two"),
                    "/chain-two": (302, f"http://127.0.0.1:{harness.foreign_port}/foreign-hit?chain=2"),
                    "/redirect-301": (301, "/landing"),
                    "/redirect-302": (302, "/landing"),
                    "/redirect-303": (303, "/landing"),
                    "/redirect-307": (307, f"http://127.0.0.1:{harness.foreign_port}/foreign-hit?code=307"),
                    "/redirect-308": (308, f"http://127.0.0.1:{harness.foreign_port}/foreign-hit?code=308"),
                }
                if path in redirects:
                    status, location = redirects[path]
                    self._reply(status, b"", {"Location": location})
                elif path == "/cookie-set":
                    self._reply(200, b"cookie set", {"Set-Cookie": "dr23=ready; Path=/; SameSite=Lax"})
                elif path == "/cookie-check":
                    body = b"cookie received" if self.headers.get("Cookie", "").find("dr23=ready") >= 0 else b"cookie missing"
                    self._reply(200, body, {"Content-Type": "text/plain"})
                elif path == "/cors":
                    self._reply(200, b'{"cors":true}', {
                        "Content-Type": "application/json",
                        "Access-Control-Allow-Origin": self.headers.get("Origin", "*"),
                        "Access-Control-Allow-Credentials": "true",
                    })
                elif path == "/stream":
                    self._reply(200, b"data: hello\n\n", {"Content-Type": "text/event-stream"})
                elif path == "/actions":
                    foreign_url = f"http://localhost:{harness.foreign_port}/api-hit"
                    ws_url = f"ws://localhost:{harness.foreign_port}/socket"
                    body = ("""<!doctype html><title>API attempts</title><script>
                    window.attempts = (async () => {
                      const u = %s;
                      try { await fetch(u); } catch (_) {}
                      try { const x = new XMLHttpRequest(); x.open('GET', u); x.send(); } catch (_) {}
                      try { window.open(u, '_blank'); } catch (_) {}
                      try { new WebSocket(%s); } catch (_) {}
                      try { await navigator.serviceWorker.register(u + '/sw.js'); } catch (_) {}
                      return true;
                    })();
                    </script>""" % (repr(foreign_url), repr(ws_url))).encode()
                    self._reply(200, body, {"Content-Type": "text/html; charset=utf-8"})
                else:
                    self._reply(200, b"<!doctype html><title>landing</title><h1 id='landing'>landing</h1>", {
                        "Content-Type": "text/html; charset=utf-8",
                    })

            def do_OPTIONS(self) -> None:
                self._record()
                if foreign:
                    self._reply(204, b"", {})
                else:
                    self._reply(204, b"", {
                        "Access-Control-Allow-Origin": self.headers.get("Origin", "*"),
                        "Access-Control-Allow-Methods": "GET, PUT, OPTIONS",
                        "Access-Control-Allow-Headers": "x-dr23-probe, content-type",
                        "Access-Control-Allow-Credentials": "true",
                    })

            def do_PUT(self) -> None:
                self._record()
                self._reply(200, b'{"updated":true}', {
                    "Content-Type": "application/json",
                    "Access-Control-Allow-Origin": self.headers.get("Origin", "*"),
                    "Access-Control-Allow-Credentials": "true",
                })

            def _reply(self, status: int, body: bytes, headers: dict[str, str]) -> None:
                self.send_response(status)
                for key, value in headers.items():
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if body:
                    self.wfile.write(body)

            def log_message(self, *_args: object) -> None:
                pass

        server = _Server(("127.0.0.1", 0), Handler)
        server.harness = self  # type: ignore[attr-defined]
        return server

    @property
    def scope_port(self) -> int:
        return int(self._scope_server.server_address[1])

    @property
    def foreign_port(self) -> int:
        return int(self._foreign_server.server_address[1])

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.scope_port}"

    @property
    def foreign_url(self) -> str:
        return f"http://127.0.0.1:{self.foreign_port}/foreign-hit"

    @property
    def foreign_host_url(self) -> str:
        return f"http://localhost:{self.scope_port}/foreign-hit"

    @property
    def foreign_hits(self) -> list[RequestRecord]:
        with self._lock:
            return list(self._foreign_hits)

    def close(self) -> None:
        for server in (self._scope_server, self._foreign_server):
            server.shutdown()
            server.server_close()
        for thread in self._threads:
            thread.join(timeout=1)

    def __enter__(self) -> "LoopbackHarness":
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()
