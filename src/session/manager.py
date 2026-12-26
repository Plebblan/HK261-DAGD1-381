"""Actor sessions: log in, attach credentials, prove liveness, and send every planned request.

``SessionManager.send`` is the one path a traffic stage uses: send policy
first, then the actor's credential, then ``client``. A 401 to an actor
believed live triggers a liveness check; if that fails the actor is logged in
again once and the step is reported ``actor_unavailable`` instead of a deny.
In an app with no identity read the 401 cannot be explained, so the actor is
logged in again and the step is sent a second time; only that answer counts.
A session that expired between two stages is logged in again by the ready check.
Credentials live in memory only and every secret value is registered for
redaction before it is used.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field, replace
from typing import Any, Iterable, Mapping

from src.client.gateway_client import ClientResponse, StepContext
from src.common.redaction import register_secret_values
from src.inference.send_policy import may_send
from src.synth.body import fill_path

ANONYMOUS = "anonymous"
# Liveness failures in which the target answered but did not accept the session.
_REJECTED_SESSION = frozenset({"identity_read_failed", "identity_mismatch"})


@dataclass(frozen=True)
class Credential:
    """How one session authenticates a request."""

    actor: str
    session_id: str
    header: str                                # header name the value goes into
    value: str = field(repr=False)             # full header value, e.g. "Bearer x" or "name=x"


@dataclass(frozen=True)
class SendResult:
    """Outcome of one planned request."""

    allowed: bool                              # the send policy let it through
    reason: str                                # send-policy reason, or actor_unavailable
    tag: str                                   # effective tag the decision used
    response: ClientResponse | None = None     # None when nothing was sent
    actor_unavailable: bool = False            # no live session for the actor
    unjudged_event: str | None = None          # first attempt, a 401 before the new login; never judged

    @property
    def status(self) -> int | None:
        """HTTP status, or None when nothing came back."""
        return self.response.status if self.response is not None else None

    @property
    def event_id(self) -> str | None:
        """Event the request was recorded under."""
        return self.response.event_id if self.response is not None else None

    def json(self) -> Any:
        """Response body parsed as JSON, or None."""
        if self.response is None or not self.response.body:
            return None
        try:
            return json.loads(self.response.body.decode("utf-8", "replace"))
        except ValueError:
            return None

    @property
    def ok(self) -> bool:
        """True for a 2xx response."""
        return self.status is not None and 200 <= self.status < 300


def json_path(document: Any, path: str) -> Any:
    """Value at a ``$.a.b`` path (dict keys or list indices), or None."""
    node = document
    for part in [p for p in path.lstrip("$").split(".") if p]:
        if isinstance(node, Mapping):
            node = node.get(part)
        elif isinstance(node, list) and part.isdigit() and int(part) < len(node):
            node = node[int(part)]
        else:
            return None
    return node


def leaves(value: Any, prefix: str = "") -> Iterable[tuple[str, Any]]:
    """(dotted path, scalar) pairs of a JSON value; list indices collapse to ``[]``."""
    if isinstance(value, Mapping):
        for key in sorted(value, key=str):
            yield from leaves(value[key], f"{prefix}.{key}" if prefix else str(key))
    elif isinstance(value, list):
        for item in value:
            yield from leaves(item, f"{prefix}[]")
    else:
        yield prefix, value


def _substitute(template: Any, secret: str, identifiers: Mapping[str, tuple[str, ...]]) -> Any:
    """Login body with ``{secret}`` and ``{identifier.<claim>}`` placeholders filled."""
    if isinstance(template, Mapping):
        return {key: _substitute(value, secret, identifiers) for key, value in template.items()}
    if isinstance(template, list):
        return [_substitute(item, secret, identifiers) for item in template]
    if isinstance(template, str):
        if template == "{secret}":
            return secret
        if template.startswith("{identifier.") and template.endswith("}"):
            values = identifiers.get(template[len("{identifier."):-1]) or ("",)
            return values[0]
        return template.replace("{secret}", secret)
    return template


class SessionManager:
    """Live sessions of the inventory's actors and the send path of every traffic stage."""

    def __init__(self, *, inventory: Any, spec: Any, client: Any, run_id: str, tagbook: Any,
                 identity_reads: Iterable[str] = (), config: Mapping[str, Any] | None = None) -> None:
        self.inventory = inventory
        self.spec = spec
        self.client = client
        self.run_id = run_id
        self.tagbook = tagbook                                     # refreshed by each stage
        self.identity_reads = tuple(identity_reads)                # candidate identity reads, in order
        self.config = dict(config or {})
        self._credentials: dict[tuple[str, str], Credential] = {}  # (actor, session) -> live credential
        self._identity_op: dict[str, str] = {}                     # actor -> identity read that proved it
        self._retired: set[tuple[str, str]] = set()                # sessions that failed a second login
        self._unavailable: set[tuple[str, str]] = set()            # sessions not live in the current stage
        self._build_seq: dict[str, int] = {}                       # stage -> last build-phase sequence number
        self.unverified_liveness: set[str] = set()                 # actors live by login only (no identity read)
        self.unavailable_reasons: dict[str, dict[str, str]] = {}   # "actor/session" -> {code, detail} of its last failure

    # ------------------------------------------------------------------ actors
    def actors(self) -> list[str]:
        """Inventory actors with at least one session, sorted."""
        return sorted(label for label, actor in self.inventory.actors.items() if label != ANONYMOUS and actor.sessions)

    def sessions(self, actor: str) -> list[str]:
        """Session ids of an actor in inventory order."""
        return [s.session_id for s in self.inventory.actors[actor].sessions]

    def is_available(self, actor: str, session_id: str | None) -> bool:
        """True when the session passed its last liveness check (anonymous always)."""
        if actor == ANONYMOUS:
            return True
        return (actor, session_id) in self._credentials and (actor, session_id) not in self._unavailable

    def next_build_sequence(self, stage: str) -> str:
        """Next build-phase sequence id ``b-<stage>-<n>``."""
        self._build_seq[stage] = self._build_seq.get(stage, 0) + 1
        return f"b-{stage}-{self._build_seq[stage]}"

    def _fail(self, actor: str, session_id: str, code: str, detail: str = "") -> None:
        """Record why a session is not live; returns None so callers can return it."""
        self.unavailable_reasons[f"{actor}/{session_id}"] = {"code": code, "detail": detail}
        return None

    def _response_failure(self, response: Any) -> tuple[str, str]:
        """Reason code and detail of a request that got no 2xx."""
        if response.gateway_verdict == "dry_run":
            return "dry_run", "no login sent"
        if response.gateway_verdict == "blocked":
            return "refused_by_gateway", str(response.gateway_reason or "")
        error = str(response.error or "")
        if response.status is not None:
            return "login_refused", str(response.status)
        if error == "timeout":
            return "timeout", ""
        if error.startswith("not_sent:"):
            return "not_sent", error.split(":", 1)[1]
        if "ConnectionRefusedError" in error:
            return "connection_refused", ""
        if "SSL" in error or "Certificate" in error:
            return "tls_error", error.split(":", 1)[1]
        return "transport", error.split(":", 1)[-1]

    # ------------------------------------------------------------------ credentials
    def _scheme(self) -> str:
        """Injection scheme: the auth block's, else the first OpenAPI security scheme, else bearer."""
        auth = self.inventory.auth
        if auth is not None and auth.inject:
            return auth.inject
        for name in sorted(getattr(self.spec, "security_schemes", {}) or {}):
            scheme = self.spec.security_schemes[name] or {}
            if scheme.get("type") == "apiKey" and scheme.get("in") == "header":
                return f"header:{scheme.get('name')}"
            if scheme.get("type") == "apiKey" and scheme.get("in") == "cookie":
                return f"cookie:{scheme.get('name')}"
            if scheme.get("type") == "http" and str(scheme.get("scheme", "")).lower() == "bearer":
                return "bearer"
        return "bearer"

    def _credential(self, actor: str, session_id: str, token: str) -> Credential:
        """Credential for a token under the injection scheme."""
        register_secret_values([token])
        scheme = self._scheme()
        if scheme.startswith("header:"):
            return Credential(actor, session_id, scheme.split(":", 1)[1], token)
        if scheme.startswith("cookie:"):
            return Credential(actor, session_id, "Cookie", f"{scheme.split(':', 1)[1]}={token}")
        return Credential(actor, session_id, "Authorization", f"Bearer {token}")

    def _login_route(self, actor: str) -> tuple[str, str, str] | None:
        """(operation_id, method, route) of the actor's login operation, from the spec or the config's extra methods."""
        key = self.inventory.login_operation(actor)
        if key is None:
            return None
        for op in self.spec.operations:
            if key in (op.operation_id, f"{op.method.upper()} {op.route_template}"):
                return op.operation_id, op.method.upper(), op.route_template
        for extra in self.config.get("extra_methods") or ():
            if key in (extra.get("id"), f"{str(extra.get('method')).upper()} {extra.get('path')}"):
                return str(extra.get("id") or key), str(extra["method"]).upper(), str(extra["path"])
        return None

    def _has_fixed_token(self, actor: str, session_id: str) -> bool:
        """True when the inventory gives the session its token, so there is no login to repeat."""
        kind = self.inventory.get_session(actor, session_id).kind
        return kind == "token" or (kind == "reference" and self.inventory.auth is None)

    async def acquire(self, actor: str, session_id: str) -> Credential | None:
        """Log a session in (or take its token as is); None when that fails."""
        if (actor, session_id) in self._retired:
            return None
        try:
            secret = self.inventory.get_credentials(actor, session_id)
        except Exception as exc:
            return self._fail(actor, session_id, "credential_unresolved", type(exc).__name__)
        auth = self.inventory.auth
        if self._has_fixed_token(actor, session_id):
            token = next(iter(secret.values()), None)
            if not token:
                return self._fail(actor, session_id, "credential_empty")
            credential = self._credential(actor, session_id, token)
            self._credentials[(actor, session_id)] = credential
            return credential
        route = self._login_route(actor)
        if route is None:
            return self._fail(actor, session_id, "login_operation_not_found", str(self.inventory.login_operation(actor)))
        operation_id, method, path = route
        value = next(iter(secret.values()), "") if secret else ""
        body = _substitute(auth.body, value, self.inventory.actors[actor].identifier_claims)
        auth_operations = set(self.inventory.auth_operations()) | {operation_id}   # the resolved id of the actor's login operation
        decision = may_send(method, "unknown", stage="auth", operation_id=operation_id, auth_operations=auth_operations)
        if not decision.allowed:
            return self._fail(actor, session_id, "refused_by_send_policy", decision.reason)
        sequence = self.next_build_sequence("auth")
        response = await self.client.request(
            method, path, step=StepContext(run_id=self.run_id, actor=actor, session_id=session_id, sequence_id=sequence, step_idx=0),
            headers={"content-type": "application/json"}, body=json.dumps(body),
        )
        if response.status is None or not 200 <= response.status < 300:
            return self._fail(actor, session_id, *self._response_failure(response))
        token = None
        if auth.token_from.startswith("set-cookie:"):
            name = auth.token_from.split(":", 1)[1]
            cookie = response.headers.get("set-cookie", "")
            for part in cookie.split(";"):
                if part.strip().startswith(f"{name}="):
                    token = part.strip().split("=", 1)[1]
        else:
            try:
                token = json_path(json.loads(response.body.decode("utf-8", "replace")), auth.token_from)
            except ValueError:
                token = None
        if not isinstance(token, str) or not token:
            return self._fail(actor, session_id, "token_not_found", auth.token_from)
        credential = self._credential(actor, session_id, token)
        self._credentials[(actor, session_id)] = credential
        return credential

    def inject(self, headers: Mapping[str, str] | None, credential: Credential | None) -> dict[str, str]:
        """Request headers with the session's credential added."""
        result = dict(headers or {})
        if credential is not None:
            result[credential.header] = credential.value
        return result

    # ------------------------------------------------------------------ liveness
    def _carries_identity(self, actor: str, body: Any) -> bool:
        """True when a response body contains one of the actor's identifier values."""
        wanted = {str(v) for v in self.inventory.actors[actor].identifiers}
        return any(str(value) in wanted for _, value in leaves(body) if value is not None)

    def _identity_candidates(self) -> list[str]:
        """Identity reads the spec offers; empty when liveness cannot be proved."""
        return [op for op in self.identity_reads if op in self.tagbook.operations]

    async def liveness(self, actor: str, session_id: str, *, stage: str) -> bool:
        """Prove a session is live with an identity read carrying the actor's identifier.

        Tries the identity read that worked for the actor before, then every
        candidate the send policy allows. Without any candidate in the spec the
        session counts as live once it holds a credential, and the actor is
        listed in ``unverified_liveness``.
        """
        credential = self._credentials.get((actor, session_id))
        if credential is None:
            credential = await self.acquire(actor, session_id)
            if credential is None:
                self._unavailable.add((actor, session_id))
                return False
        candidates = self._identity_candidates()
        if not candidates:
            self.unverified_liveness.add(actor)
            self._unavailable.discard((actor, session_id))
            self.unavailable_reasons.pop(f"{actor}/{session_id}", None)
            return True
        ordered = sorted(candidates, key=lambda op: (op != self._identity_op.get(actor), op))
        last: SendResult | None = None
        for operation_id in ordered:
            result = await self._raw_send(stage=stage, operation_id=operation_id, actor=actor, session_id=session_id,
                                          credential=credential, step=self._build_step(stage))
            if result.ok and self._carries_identity(actor, result.json()):
                self._identity_op[actor] = operation_id
                self._unavailable.discard((actor, session_id))
                self.unavailable_reasons.pop(f"{actor}/{session_id}", None)
                return True
            last = result
        self._unavailable.add((actor, session_id))
        if last.ok:
            self._fail(actor, session_id, "identity_mismatch", "no identity read returned the actor's identifiers")
        elif not last.allowed:
            self._fail(actor, session_id, "identity_read_refused", last.reason)
        else:
            code, detail = self._response_failure(last.response)
            self._fail(actor, session_id, "identity_read_failed" if code == "login_refused" else code, detail)
        return False

    async def _live_or_renewed(self, actor: str, session_id: str, *, stage: str) -> bool:
        """Liveness, with one new login when the target no longer accepts the credential held so far."""
        key = (actor, session_id)
        held = key in self._credentials
        if await self.liveness(actor, session_id, stage=stage):
            return True
        code = (self.unavailable_reasons.get(f"{actor}/{session_id}") or {}).get("code")
        if not held or code not in _REJECTED_SESSION or self._has_fixed_token(actor, session_id):
            return False
        self._credentials.pop(key, None)
        return await self.acquire(actor, session_id) is not None and await self.liveness(actor, session_id, stage=stage)

    async def ready_check(self, *, stage: str) -> dict[str, Any]:
        """Liveness of every session at the start of a traffic stage, renewing those that expired.

        First one connection to the target (skipped in a dry run); when it
        fails, no login is tried and every session is ``target_unreachable``.
        Returns {"live": [...], "unavailable": [...], "reasons": {"actor/session": {code, detail}}}.
        """
        live: list[str] = []
        unavailable: list[str] = []
        check = getattr(self.client, "check_connection", None)
        failure = await check() if check is not None else None
        for actor in self.actors():
            for session_id in self.sessions(actor):
                if failure is not None:
                    self._unavailable.add((actor, session_id))
                    self._fail(actor, session_id, "target_unreachable", failure)
                    unavailable.append(f"{actor}/{session_id}")
                    continue
                (live if await self._live_or_renewed(actor, session_id, stage=stage) else unavailable).append(f"{actor}/{session_id}")
        return {"live": live, "unavailable": unavailable,
                "reasons": {key: dict(self.unavailable_reasons.get(key) or {"code": "unknown", "detail": ""}) for key in unavailable}}

    def announce(self, ready: Mapping[str, Any], progress: Any) -> None:
        """One console line per unavailable session (one line in a dry run); never a secret."""
        reasons = ready.get("reasons") or {}
        if reasons and all(r.get("code") == "dry_run" for r in reasons.values()):
            progress.notice("dry run: no login sent, actors marked unavailable (dry_run)")
            return
        for key in ready.get("unavailable") or ():
            reason = reasons.get(key) or {}
            detail = f" {reason['detail']}" if reason.get("detail") and reason.get("detail") != reason.get("code") else ""
            progress.notice(f"actor {key} unavailable: {reason.get('code', 'unknown')}{detail}")

    # ------------------------------------------------------------------ sending
    def _build_step(self, stage: str) -> dict[str, Any]:
        """Step fields of a one-request build-phase sequence."""
        return {"sequence_id": self.next_build_sequence(stage), "step_idx": 0}

    async def _raw_send(self, *, stage: str, operation_id: str, actor: str, session_id: str | None,
                        credential: Credential | None, step: Mapping[str, Any], path_values: Mapping[str, Any] | None = None,
                        query: str = "", body: Any = None, same_sequence_object: bool = False) -> SendResult:
        """Send policy, credential, client: one request with no 401 handling."""
        record = self.tagbook.operations.get(operation_id)
        if record is None:
            return SendResult(False, "unknown_operation", "unknown")
        tag = self.tagbook.tag(operation_id).tag
        decision = may_send(record["method"], tag, stage=stage, operation_id=operation_id, same_sequence_object=same_sequence_object)
        if not decision.allowed:
            return SendResult(False, decision.reason, tag)
        path = fill_path(record["route_template"], path_values or {})
        headers = {"content-type": "application/json"} if body is not None else {}
        response = await self.client.request(
            record["method"], path, query=query, headers=self.inject(headers, credential),
            body=None if body is None else json.dumps(body),
            step=StepContext(run_id=self.run_id, actor=actor, session_id=session_id, **dict(step)),
        )
        return SendResult(True, decision.reason, tag, response)

    async def send(self, *, stage: str, operation_id: str, actor: str, session_id: str | None = None,
                   step: Mapping[str, Any] | None = None, path_values: Mapping[str, Any] | None = None,
                   query: str = "", body: Any = None, same_sequence_object: bool = False) -> SendResult:
        """Send one planned request as an actor; ``step`` holds the sequence fields (build-phase when omitted).

        After a 401: with an identity read, a live session keeps the 401 as its
        answer and a dead one is logged in again for later steps. Without one,
        a new login is followed by one more attempt, whose answer is returned.
        """
        step = dict(step) if step is not None else self._build_step(stage)
        if actor == ANONYMOUS:
            return await self._raw_send(stage=stage, operation_id=operation_id, actor=actor, session_id=None,
                                        credential=None, step=step, path_values=path_values, query=query, body=body,
                                        same_sequence_object=same_sequence_object)
        if not self.is_available(actor, session_id):
            return SendResult(False, "actor_unavailable", "unknown", actor_unavailable=True)

        async def attempt() -> SendResult:
            """The planned request with the session's current credential."""
            return await self._raw_send(stage=stage, operation_id=operation_id, actor=actor, session_id=session_id,
                                        credential=self._credentials[(actor, session_id)], step=step, path_values=path_values,
                                        query=query, body=body, same_sequence_object=same_sequence_object)

        result = await attempt()
        if result.status != 401:
            return result
        no_verdict = replace(result, reason="actor_unavailable", actor_unavailable=True)
        if not self._identity_candidates():
            if self._has_fixed_token(actor, session_id) or not await self._log_in_again(actor, session_id):
                return no_verdict
            return replace(await attempt(), unjudged_event=result.event_id)
        if await self.liveness(actor, session_id, stage=stage):
            return result
        if await self._log_in_again(actor, session_id):
            await self.liveness(actor, session_id, stage=stage)
        return no_verdict

    async def _log_in_again(self, actor: str, session_id: str) -> bool:
        """Replace the session's credential with a new login; a session that cannot log in is retired."""
        self._credentials.pop((actor, session_id), None)
        if await self.acquire(actor, session_id) is not None:
            return True
        self._retired.add((actor, session_id))
        return False
