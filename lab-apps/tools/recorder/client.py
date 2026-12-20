"""Small RunTrace HTTP client for the shared reverse-proxy gateway.

This module intentionally contains no allowlist, policy, budget, or audit logic.
Every API request is sent to the local reverse proxy, where src.gateway.engine
makes the decision and src.store persists the evidence.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urljoin, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

import yaml


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # A redirect is a new request and must not silently bypass the gateway.
        return None


_NO_REDIRECT_OPENER = build_opener(_NoRedirect)
_DIRECT_PROXY_OPENER = build_opener(_NoRedirect, ProxyHandler({}))


class GatewayDenied(RuntimeError):
    """The shared proxy denied a RunTrace operation."""


@dataclass
class GatewayResult:
    run_id: str
    sequence_id: str
    actor: str
    method: str
    path: str
    query_params: dict | None
    request_headers: dict[str, str]
    status_code: int
    elapsed_ms: float
    request_sha256: str
    response_sha256: str
    response: Any
    allowlist_id: str | None
    request_id: str
    response_body: bytes
    response_headers: dict[str, str]


def _loopback_http_url(value: str, label: str):
    parsed = urlsplit(value)
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"{label} has an invalid port") from exc
    if (
        parsed.scheme != "http"
        or parsed.hostname not in {"127.0.0.1", "localhost", "::1"}
        or port is None
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError(f"{label} must be a loopback HTTP URL with an explicit port")
    return parsed


class RunTraceClient:
    """RunTrace HTTP transport for the shared proxy or an explicit HTTP proxy."""

    def __init__(
        self,
        allowlist_path: str | Path = "runtrace_allowlist.json",
        base_url: str | None = None,
        *,
        dry_run: bool = False,
        rso_path: str | Path = "cyber-range/model/rso.yaml",
        proxy_url: str | None = None,
        event_log: str | Path | None = None,
        profile_id: str = "runtrace",
        run_id: str | None = None,
        workflow_id: str | None = None,
        target_id: str | None = None,
        direct_proxy: bool = False,
        timeout: float = 15.0,
    ):
        self.allowlist_path = Path(allowlist_path)
        self.base_url = (base_url or os.getenv("LAB_API_BASE_URL") or "").rstrip("/")
        self.proxy_url = (proxy_url or os.getenv("RUNTRACE_GATEWAY_URL") or "").rstrip("/")
        self.direct_proxy = direct_proxy
        if not self.proxy_url and not dry_run:
            raise GatewayDenied("RUNTRACE_GATEWAY_URL must point to the shared local reverse proxy.")
        if self.direct_proxy:
            target = _loopback_http_url(self.base_url, "target URL")
            proxy = _loopback_http_url(self.proxy_url, "Burp proxy URL")
            self.target_authority = target.netloc
            self.proxy_authority = proxy.netloc
        elif self.proxy_url:
            parsed_proxy = urlsplit(self.proxy_url)
            if parsed_proxy.scheme != "http" or parsed_proxy.hostname not in {"127.0.0.1", "localhost", "::1"}:
                raise GatewayDenied("RunTrace may connect only to a loopback HTTP gateway listener.")
        self.dry_run = bool(dry_run)
        self.run_id = run_id or os.getenv("RUNTRACE_RUN_ID") or uuid.uuid4().hex
        self.workflow_id = workflow_id or "runtrace"
        self.target_id = target_id or profile_id
        self.timeout = timeout
        self._closed = False
        self.actor_registry: dict[str, dict[str, Any]] = {}
        registry = Path(rso_path)
        if registry.exists():
            raw = registry.read_text(encoding="utf-8")
            try:
                data = json.loads(raw)
            except json.JSONDecodeError:
                data = yaml.safe_load(raw) or {}
            if isinstance(data, dict):
                self.actor_registry = {
                    str(row.get("ID")): row for row in data.get("actors", [])
                    if isinstance(row, dict) and row.get("ID") is not None
                }
        self._dry_counter = 0

    @staticmethod
    def redact(value: Any) -> Any:
        secrets = {
            "authorization", "email", "password", "token", "accesstoken",
            "refreshtoken", "secret", "cvv", "otp", "cookie", "set-cookie",
            "x-lab-key", "x-lab-admin-token",
        }
        if isinstance(value, dict):
            return {
                key: "[REDACTED]" if key.lower() in secrets else RunTraceClient.redact(item)
                for key, item in value.items()
            }
        if isinstance(value, list):
            return [RunTraceClient.redact(item) for item in value]
        return value

    def _request(
        self, method: str, path: str, *, actor: str, token: str | None,
        params: dict | None, json_body: Any, content: bytes | None,
        headers: dict | None, run_id: str, sequence_id: str,
        approval: bool, workflow_id: str | None, step_idx: int | None,
    ) -> tuple[int, bytes, dict[str, str], float]:
        if self.dry_run:
            self._dry_counter += 1
            return 200, json.dumps({"dry_run": True, "method": method, "path": path}).encode(), {}, 0.0
        query = urlencode(params or {}, doseq=True)
        if self.direct_proxy:
            url = self.base_url + "/" + path.lstrip("/")
        else:
            url = self.proxy_url + "/" + path.lstrip("/")
        if query:
            url += "?" + query
        outgoing = {str(k): str(v) for k, v in (headers or {}).items()}
        outgoing.update({
            "X-RunTrace-Actor": actor,
            "X-Lab-Run-Id": run_id,
            "X-Lab-Sequence-Id": sequence_id,
            "X-Lab-Workflow-Id": workflow_id or self.workflow_id,
            "X-Lab-Valid-Request": outgoing.get("x-lab-valid-request", "true"),
        })
        if step_idx is not None:
            outgoing["X-Lab-Step-Index"] = str(step_idx)
        if token:
            outgoing["Authorization"] = "Bearer " + token
        if self.direct_proxy:
            outgoing["Host"] = self.target_authority
        data = content if content is not None else (
            json.dumps(json_body, separators=(",", ":"), ensure_ascii=False).encode()
            if json_body is not None else None
        )
        if json_body is not None:
            outgoing.setdefault("Content-Type", "application/json")
        req = Request(url, data=data, headers=outgoing, method=method.upper())
        if self.direct_proxy:
            req.set_proxy(self.proxy_authority, "http")
        started = time.perf_counter()
        try:
            opener = _DIRECT_PROXY_OPENER if self.direct_proxy else _NO_REDIRECT_OPENER
            response = opener.open(req, timeout=self.timeout)
            status, raw = response.status, response.read()
            response_headers = {k.lower(): v for k, v in response.headers.items()}
        except HTTPError as exc:
            status, raw = exc.code, exc.read()
            response_headers = {k.lower(): v for k, v in exc.headers.items()}
        except URLError as exc:
            message = "Burp proxy unavailable" if self.direct_proxy else "Shared gateway unavailable"
            raise GatewayDenied(f"{message}: {exc.reason}") from exc
        elapsed = (time.perf_counter() - started) * 1000
        return status, raw, response_headers, round(elapsed, 3)

    @staticmethod
    def _origin(parts):
        scheme = parts.scheme.lower()
        host = (parts.hostname or "").lower()
        try:
            port = parts.port
        except ValueError as exc:
            raise GatewayDenied("Redirect URL has an invalid port.") from exc
        if port is None:
            port = 443 if scheme == "https" else 80 if scheme == "http" else None
        return scheme, host, port

    def _resolve_redirect(self, location: str, current_path: str) -> str:
        """Resolve Location while pinning it to the configured target origin."""
        if not location or any(ord(char) < 32 for char in location):
            raise GatewayDenied("Redirect Location is empty or contains control characters.")
        if "\\\\" in location:
            raise GatewayDenied("Redirect Location contains a backslash.")
        if self.base_url:
            base = self.base_url + (current_path if current_path.startswith("/") else "/" + current_path)
        else:
            base = "http://gateway-relative.invalid/" + current_path.lstrip("/")
        resolved = urljoin(base, location)
        parts = urlsplit(resolved)
        if parts.username is not None or parts.password is not None:
            raise GatewayDenied("Redirect URLs containing user-info are not permitted.")
        if parts.fragment:
            raise GatewayDenied("Redirect URLs containing fragments are not permitted.")
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            raise GatewayDenied("Redirect Location must resolve to an HTTP(S) target.")
        if self.base_url:
            target = urlsplit(self.base_url)
            if self._origin(parts) != self._origin(target):
                raise GatewayDenied("Cross-origin redirects are not permitted.")
            if parts.scheme != target.scheme:
                raise GatewayDenied("Redirect scheme changes and HTTPS downgrade are not permitted.")
        elif parts.netloc != "gateway-relative.invalid":
            raise GatewayDenied("Absolute redirects require a configured target base_url.")
        path = parts.path or "/"
        if not path.startswith("/") or path.startswith("//"):
            raise GatewayDenied("Redirect path is not a valid origin-relative path.")
        return path + (("?" + parts.query) if parts.query else "")

    def send(
        self, *, actor: str, method: str, path: str, token: str | None = None,
        params: dict | None = None, json_body: Any = None, content: bytes | None = None,
        headers: dict | None = None, run_id: str | None = None,
        sequence_id: str | None = None, approval: bool = False,
        workflow_id: str | None = None, step_idx: int | None = None,
        follow_redirects: bool = False, max_redirects: int = 5,
    ) -> GatewayResult | dict:
        if max_redirects < 0 or max_redirects > 10:
            raise ValueError("max_redirects must be between 0 and 10")
        run_id = run_id or self.run_id
        sequence_id = sequence_id or f"{run_id}-sequence-001"
        current_method = method.upper()
        current_path = path
        current_params = params
        current_json = json_body
        current_content = content
        current_headers = dict(headers or {})
        current_token = token
        current_approval = approval
        visited: set[tuple[str, str]] = set()
        redirects = 0

        while True:
            normalized_path = current_path
            if current_params:
                normalized_path += "?" + urlencode(current_params, doseq=True)
            fingerprint = (current_method, normalized_path)
            if fingerprint in visited:
                raise GatewayDenied("Redirect loop detected; request was stopped.")
            visited.add(fingerprint)

            status, raw, response_headers, elapsed = self._request(
                current_method, current_path, actor=actor, token=current_token,
                params=current_params, json_body=current_json, content=current_content,
                headers=current_headers, run_id=run_id, sequence_id=sequence_id,
                approval=current_approval, workflow_id=workflow_id, step_idx=step_idx,
            )
            try:
                payload = json.loads(raw) if raw else None
            except (UnicodeDecodeError, json.JSONDecodeError):
                payload = {"text": raw[:8192].decode("utf-8", "replace")}
            request_material = json.dumps({
                "method": current_method, "path": current_path, "params": current_params or {},
                "body": self.redact(current_json),
            }, sort_keys=True, separators=(",", ":"), default=str).encode()
            request_hash = hashlib.sha256(request_material).hexdigest()
            response_hash = hashlib.sha256(raw).hexdigest()
            result = GatewayResult(
                run_id=run_id, sequence_id=sequence_id, actor=actor,
                method=current_method, path=current_path, query_params=current_params or None,
                request_headers=self.redact(current_headers), status_code=status,
                elapsed_ms=elapsed, request_sha256=request_hash,
                response_sha256=response_hash, response=payload,
                allowlist_id=response_headers.get("x-gateway-rule"),
                request_id=response_headers.get("x-request-id", str(uuid.uuid4())),
                response_body=raw,
                response_headers={
                    key: value for key, value in response_headers.items()
                    if key in {
                        "content-type", "content-encoding", "content-disposition", "content-language",
                        "location", "set-cookie", "www-authenticate", "x-request-id",
                        "x-gateway-verdict", "x-gateway-rule", "cache-control", "date", "etag",
                        "expires", "last-modified", "pragma", "vary",
                        "access-control-allow-origin", "access-control-allow-credentials",
                        "access-control-allow-headers", "access-control-allow-methods",
                        "access-control-expose-headers", "access-control-max-age",
                    }
                },
            )
            if self.dry_run or response_headers.get("x-gateway-verdict") == "dry_run":
                return {
                    "dry_run": True, "method": current_method, "path": current_path,
                    "run_id": run_id, "sequence_id": sequence_id,
                    "request_sha256": request_hash,
                }

            location = response_headers.get("location")
            if not follow_redirects or status not in {301, 302, 303, 307, 308} or not location:
                return result
            if redirects >= max_redirects:
                raise GatewayDenied(f"Redirect limit exceeded ({max_redirects}).")
            next_path = self._resolve_redirect(location, current_path)
            if status == 303 and current_method != "HEAD":
                current_method = "GET"
                current_json = None
                current_content = None
                current_params = None
                current_headers = {
                    key: value for key, value in current_headers.items()
                    if key.lower() not in {"content-length", "content-type", "transfer-encoding"}
                }
            elif status in {301, 302} and current_method == "POST":
                current_method = "GET"
                current_json = None
                current_content = None
                current_params = None
                current_headers = {
                    key: value for key, value in current_headers.items()
                    if key.lower() not in {"content-length", "content-type", "transfer-encoding"}
                }
            current_path = next_path
            # A redirect is a new policy decision: never carry approval implicitly.
            current_approval = False
            # Do not let metadata from the original operation authorize or
            # misclassify the redirected operation at the gateway.
            current_headers = {
                key: value for key, value in current_headers.items()
                if key.lower() not in {
                    "x-lab-operation-id", "x-lab-object-id",
                }
            }
            redirects += 1

    def issue_token(
        self, actor: str, email: str, password: str, run_id: str | None = None,
        *, sequence_id: str | None = None, step_idx: int | None = None,
        workflow_id: str | None = None, interaction: dict | None = None,
    ) -> str:
        metadata = interaction or {}
        headers = {"X-Lab-Valid-Request": "true"}
        for source, target in (
            ("operation_id", "X-Lab-Operation-Id"), ("screen", "X-Lab-Screen"),
            ("action", "X-Lab-User-Action"), ("object_id", "X-Lab-Object-Id"),
            ("sequence", "X-Lab-Usecase-Step"),
        ):
            if metadata.get(source) is not None:
                headers[target] = str(metadata[source])
        result = self.send(
            actor=actor, method="POST", path="/__lab/auth/token",
            json_body={"Email": email, "Password": password}, headers=headers,
            run_id=run_id, sequence_id=sequence_id, workflow_id=workflow_id,
            step_idx=step_idx,
        )
        if isinstance(result, dict) and result.get("dry_run"):
            return "DRY_RUN_TOKEN"
        if result.status_code >= 400:
            raise GatewayDenied(f"Token endpoint returned {result.status_code}: {result.response}")
        payload = result.response if isinstance(result.response, dict) else {}
        token = payload.get("AccessToken") or payload.get("Token") or payload.get("access_token")
        if not token:
            raise GatewayDenied("Token endpoint did not return a recognized token field.")
        return str(token)

    def close(self) -> None:
        self._closed = True


SafetyGateway = RunTraceClient
