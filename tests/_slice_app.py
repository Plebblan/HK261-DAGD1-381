"""A tiny ticket app on 127.0.0.1 for the pipeline-slice tests, with its spec, config and inventory.

Users log in, read ``/users/me``, create tickets and read them back. The item
read can be built with or without an object-level check (``flawed``) so the
oracle has a known answer. Every ticket read carries a changing ``read_count``,
so the volatile mask has something to mask.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

USERS = {
    "alice": {"id": "u-1", "password": "pw-alice-1", "tenant": "acme"},
    "bob": {"id": "u-2", "password": "pw-bob-22", "tenant": "acme"},
    "gina": {"id": "u-3", "password": "pw-gina-333", "tenant": "globex"},
}

SPEC = {
    "openapi": "3.0.3",
    "info": {"title": "slice", "version": "1"},
    "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
    "security": [{"bearer": []}],
    "paths": {
        "/auth/login": {"post": {"operationId": "login", "security": [],
                                 "requestBody": {"content": {"application/json": {"schema": {
                                     "type": "object", "required": ["username", "password"],
                                     "properties": {"username": {"type": "string"}, "password": {"type": "string"}}}}}},
                                 "responses": {"200": {"description": "ok"}}}},
        "/users/me": {"get": {"operationId": "get_me", "responses": {"200": {"description": "ok"}}}},
        "/tickets": {
            "get": {"operationId": "list_tickets", "responses": {"200": {"description": "ok"}}},
            "post": {"operationId": "create_ticket",
                     "requestBody": {"content": {"application/json": {"schema": {
                         "type": "object", "required": ["title"],
                         "properties": {"title": {"type": "string"}, "priority": {"type": "string", "enum": ["low", "high"]}}}}}},
                     "responses": {"201": {"description": "created", "content": {"application/json": {"schema": {
                         "type": "object", "properties": {"id": {"type": "string"}}}}}}}},
        },
        "/tickets/{ticket_id}": {"get": {
            "operationId": "get_ticket",
            "parameters": [{"name": "ticket_id", "in": "path", "required": True, "schema": {"type": "string"}}],
            "responses": {"200": {"description": "ok", "content": {"application/json": {"schema": {
                "type": "object", "properties": {"id": {"type": "string"}, "title": {"type": "string"},
                                                 "owner": {"type": "string"}, "tenant_id": {"type": "string"},
                                                 "priority": {"type": "string", "enum": ["low", "high"]},
                                                 "read_count": {"type": "integer"}}}}}}}}},
        "/health": {"get": {"operationId": "health", "security": [], "responses": {"200": {"description": "ok"}}}},
    },
}


class TicketApp:
    """In-memory ticket app behind a threaded HTTP server."""

    def __init__(self, *, flawed: bool = False) -> None:
        self.flawed = flawed                       # item read skips the owner check
        self.tokens: dict[str, str] = {}           # token -> username
        self.tickets: dict[str, dict] = {}         # id -> ticket
        self.requests: list[tuple[str, str]] = []  # (method, path) of every request served
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        """Stop the server."""
        self.server.shutdown()
        self.server.server_close()

    def _route(self, method: str, path: str, user: str | None, body: dict) -> tuple[int, object]:
        """Status and JSON body of one request."""
        if method == "POST" and path == "/auth/login":
            found = USERS.get(body.get("username"))
            if not found or found["password"] != body.get("password"):
                return 401, {"error": "bad credentials"}
            token = f"tok-{body['username']}-{len(self.tokens) + 1}"
            self.tokens[token] = body["username"]
            return 200, {"token": token}
        if path == "/health":
            return 200, {"ok": True}
        if user is None:
            return 401, {"error": "login required"}
        me = USERS[user]
        if method == "GET" and path == "/users/me":
            return 200, {"id": me["id"], "username": user, "tenant": me["tenant"]}
        if method == "POST" and path == "/tickets":
            ticket_id = f"t-{len(self.tickets) + 1}"
            self.tickets[ticket_id] = {"id": ticket_id, "title": body.get("title"), "owner": me["id"],
                                       "tenant_id": me["tenant"], "priority": body.get("priority", "low"), "read_count": 0}
            return 201, {"id": ticket_id}
        if method == "GET" and path == "/tickets":
            return 200, [{"id": t["id"], "title": t["title"]} for t in self.tickets.values() if t["owner"] == me["id"]]
        if method == "GET" and path.startswith("/tickets/"):
            ticket = self.tickets.get(path.rsplit("/", 1)[-1])
            if ticket is None or (not self.flawed and ticket["owner"] != me["id"]):
                return 404, {"error": "not found"}
            ticket["read_count"] += 1
            return 200, dict(ticket)
        return 404, {"error": "no route"}

    def _handler(self):
        app = self

        class Handler(BaseHTTPRequestHandler):
            def _serve(self):
                length = int(self.headers.get("content-length") or 0)
                raw = self.rfile.read(length) if length else b""
                try:
                    body = json.loads(raw) if raw else {}
                except ValueError:
                    body = {}
                auth = self.headers.get("authorization") or ""
                user = app.tokens.get(auth[7:]) if auth.lower().startswith("bearer ") else None
                app.requests.append((self.command, self.path))
                status, payload = app._route(self.command, self.path.split("?")[0], user, body if isinstance(body, dict) else {})
                data = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _serve

            def log_message(self, *args):
                pass

        return Handler


def write_inputs(folder: Path, port: int) -> dict[str, Path]:
    """Spec, config and inventory for the app on ``port``, written under ``folder/slice/``."""
    target = folder / "slice"
    target.mkdir(parents=True, exist_ok=True)
    spec = target / "openapi.json"
    spec.write_text(json.dumps(SPEC), encoding="utf-8")
    config = target / "config.yaml"
    config.write_text(
        "target_id: slice\n"
        f"target: {{base_url: \"http://127.0.0.1:{port}\"}}\n"
        f"scope: {{in_scope_hosts: [\"127.0.0.1:{port}\"]}}\n"
        "undocumented_policy: block\n"
        "budgets: {max_requests_per_run: 2000, rate_per_second: 1000}\n"
        "run_control: {rate_min: 1000, rate_max: 1000}\n",
        encoding="utf-8",
    )
    actors = []
    for name, user in USERS.items():
        actors.append(
            f"  - label: actor-{name}\n    role: member\n    tenant: {user['tenant']}\n"
            f"    sessions:\n      - {{session_id: actor-{name}-1, password: {user['password']}}}\n"
            f"    identifiers: {{username: {name}, user_id: {user['id']}}}\n"
        )
    inventory = target / "inventory.yaml"
    inventory.write_text(
        "schema_version: \"1.0.0\"\ntarget_id: slice\n"
        "auth:\n  login_operation: login\n  body: {username: \"{identifier.username}\", password: \"{secret}\"}\n"
        "  token_from: $.token\n"
        "actors:\n" + "".join(actors),
        encoding="utf-8",
    )
    return {"openapi": spec, "config": config, "inventory": inventory}


def run_slice(folder: Path, route=None, *, flawed: bool = False, rules: str = "", spec: dict | None = None,
              config: str = "") -> tuple[Path, TicketApp]:
    """Run the whole pipeline on the ticket app; returns the run folder and the closed app.

    ``route(app, original)`` may replace the app's routing, ``spec`` its OpenAPI
    document; ``rules`` and ``config`` are appended to the inventory and config.
    """
    from src.cli import main

    app = TicketApp(flawed=flawed)
    try:
        if route is not None:
            app._route = route(app, app._route)
        inputs = write_inputs(folder, app.port)
        if spec is not None:
            inputs["openapi"].write_text(json.dumps(spec), encoding="utf-8")
        for name, text in (("inventory", rules), ("config", config)):
            with inputs[name].open("a", encoding="utf-8") as stream:
                stream.write(text)
        code = main(["run", "--config", str(inputs["config"]), "--openapi", str(inputs["openapi"]),
                     "--inventory", str(inputs["inventory"]), "--runs-root", str(folder / "runs"), "--seed-id", "s"])
        assert code == 0
    finally:
        app.close()
    return next(p for p in (folder / "runs" / "slice").iterdir() if p.is_dir()), app
