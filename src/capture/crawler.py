"""Gateway-mediated Playwright crawling and redacted HAR generation."""

from __future__ import annotations

import asyncio
import json
import logging
import time
from datetime import datetime, timezone
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any, Awaitable, Callable, Mapping, Sequence
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from src.common.logging import log_context
from src.common.redaction import redact_log_text, redact_payload

from .base import CaptureExchange, CaptureResponse, ExchangeObserver, GatewaySender

logger = logging.getLogger(__name__)
MAX_HAR_BODY_BYTES = 1_000_000   # larger bodies are replaced by a placeholder in the HAR


def make_gateway_route(
    gateway_sender: GatewaySender,
    *,
    on_exchange: ExchangeObserver | None = None,
) -> Callable[[Any], Awaitable[None]]:
    """Create a fail-closed Playwright route handler backed by the gateway.

    The sender receives method, absolute URL, headers, and raw body bytes. It
    must perform the request through the shared Safety Gateway and return the
    response for Playwright to fulfill. No route is continued to the network.
    """
    async def handle(route: Any) -> None:
        """Send one browser request through the gateway and fulfil it; abort on any failure."""
        request = route.request
        parsed = urlsplit(request.url)
        if parsed.scheme not in {"http", "https"} or request.resource_type == "websocket":
            await route.abort("blockedbyclient")
            return
        started = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        start = time.perf_counter()
        headers = dict(await request.all_headers())
        body = request.post_data_buffer
        try:
            response = await gateway_sender(request.method, request.url, headers, body)
            if (
                not isinstance(response, CaptureResponse)
                or not 200 <= response.status <= 599
                or not isinstance(response.body, bytes)
                or not isinstance(response.headers, Mapping)
            ):
                raise TypeError("gateway sender returned an invalid CaptureResponse")
            elapsed = (time.perf_counter() - start) * 1000
            if on_exchange is not None:
                on_exchange(CaptureExchange(
                    started_at=started,
                    elapsed_ms=round(elapsed, 3),
                    method=request.method.upper(),
                    url=request.url,
                    request_headers=headers,
                    request_body=body,
                    status=response.status,
                    response_headers={str(key): str(value) for key, value in response.headers.items()},
                    response_body=response.body,
                ))
            await route.fulfill(
                status=response.status,
                headers=dict(response.headers),
                body=response.body,
            )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            with log_context(component="capture"):
                logger.error(
                    "capture action_failure: gateway request failed host=%s path=%s error=%s",
                    parsed.hostname or "unknown",
                    parsed.path or "/",
                    redact_log_text(str(exc)),
                )
            await route.abort("failed")

    return handle


def safety_gateway_sender(
    gateway: Any,
    *,
    actor: str,
    run_id: str,
    sequence_id: str,
    workflow_id: str = "capture",
) -> GatewaySender:
    """Adapt ``SafetyGateway.send`` into the async sender required by capture."""
    if not actor or not run_id or not sequence_id:
        raise ValueError("actor, run_id, and sequence_id are required")

    async def send(method: str, url: str, headers: dict[str, str], body: bytes | None) -> CaptureResponse:
        """Send one request through ``gateway.send`` in a worker thread."""
        parsed = urlsplit(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("gateway sender only accepts absolute HTTP(S) URLs")
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        result = await asyncio.to_thread(
            gateway.send,
            actor=actor,
            method=method,
            path=path,
            content=body,
            headers=headers,
            run_id=run_id,
            sequence_id=sequence_id,
            workflow_id=workflow_id,
        )
        if isinstance(result, dict) and result.get("dry_run"):
            raise RuntimeError("browser capture cannot use a dry-run gateway")
        return CaptureResponse(
            status=result.status_code,
            headers=result.response_headers,
            body=result.response_body,
        )

    return send


def _header_pairs(headers: Mapping[str, str]) -> list[dict[str, str]]:
    """Redacted HAR header list."""
    raw = [{"name": str(name), "value": str(value)} for name, value in headers.items()]
    return redact_payload(raw)


def _cookie_pairs(cookie_header: str | None) -> list[dict[str, str]]:
    """HAR cookies of a Cookie header, names only (values masked)."""
    if not cookie_header:
        return []
    cookie = SimpleCookie()
    try:
        cookie.load(cookie_header)
    except Exception:
        return []
    return [{"name": name, "value": "[REDACTED]"} for name in cookie]


def _set_cookie_pairs(cookie_header: str | None) -> list[dict[str, Any]]:
    """HAR cookies of a Set-Cookie header with their attributes, values masked."""
    if not cookie_header:
        return []
    cookie = SimpleCookie()
    try:
        cookie.load(cookie_header)
    except Exception:
        return []
    result = []
    for name, morsel in cookie.items():
        row: dict[str, Any] = {"name": name, "value": "[REDACTED]"}
        for source, target in (("path", "path"), ("domain", "domain"), ("expires", "expires")):
            if morsel[source]:
                row[target] = morsel[source]
        if morsel["httponly"]:
            row["httpOnly"] = True
        if morsel["secure"]:
            row["secure"] = True
        if morsel["samesite"]:
            row["sameSite"] = morsel["samesite"]
        result.append(row)
    return redact_payload(result)


def _safe_body(body: bytes | None, content_type: str) -> tuple[str | None, str | None]:
    """(redacted body text, MIME override) for the HAR; oversized and binary bodies become placeholders."""
    if not body:
        return None, None
    if len(body) > MAX_HAR_BODY_BYTES:
        return f"[body omitted: exceeds {MAX_HAR_BODY_BYTES}-byte capture limit]", None
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        return "[binary body omitted]", None
    mime = content_type.split(";", 1)[0].strip().lower()
    if mime == "application/json" or mime.endswith("+json"):
        try:
            value = redact_payload(json.loads(text))
            return json.dumps(value, ensure_ascii=False, separators=(",", ":")), "application/json"
        except (json.JSONDecodeError, TypeError):
            pass
    return redact_log_text(text), None


def _content_type(headers: Mapping[str, str]) -> str:
    """Content-Type header value, case-insensitive; octet-stream when absent."""
    return next((value for name, value in headers.items() if name.lower() == "content-type"), "application/octet-stream")


# Query keys whose value is masked when the key contains one of these words.
_SENSITIVE_QUERY_KEYS = (
    "authorization", "auth", "password", "passwd", "secret", "token", "jwt",
    "session", "access_token", "refresh_token", "api_key", "client_secret",
)


def _safe_url_parts(url: str) -> tuple[str, list[dict[str, str]]]:
    """(redacted URL, redacted HAR queryString); user info is dropped."""
    parsed = urlsplit(url)
    hostname = parsed.hostname or ""
    netloc = f"[{hostname}]" if ":" in hostname and not hostname.startswith("[") else hostname
    try:
        if parsed.port is not None:
            netloc = f"{netloc}:{parsed.port}"
    except ValueError:
        netloc = hostname
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    safe_pairs = [
        (key, "[REDACTED]" if any(secret in key.lower().replace("-", "_") for secret in _SENSITIVE_QUERY_KEYS) else value)
        for key, value in pairs
    ]
    query = urlencode(safe_pairs, doseq=True)
    safe_path = redact_log_text(parsed.path)
    safe_fragment = redact_log_text(parsed.fragment)
    safe_url = urlunsplit((parsed.scheme, netloc, safe_path, query, safe_fragment))
    query_fields = [{"name": key, "value": value} for key, value in safe_pairs]
    return safe_url, query_fields


def _har_entry(exchange: CaptureExchange, *, actor: str, field_access: list[str]) -> dict[str, Any]:
    """One redacted HAR entry, with the actor and the JSON fields the page read."""
    safe_url, safe_query = _safe_url_parts(exchange.url)
    safe_request_headers = _header_pairs(exchange.request_headers)
    safe_response_headers = _header_pairs(exchange.response_headers)
    request_content_type = _content_type(exchange.request_headers)
    response_content_type = _content_type(exchange.response_headers)
    request_text, request_mime = _safe_body(exchange.request_body, request_content_type)
    response_text, response_mime = _safe_body(exchange.response_body, response_content_type)
    request_body_size = len(exchange.request_body or b"")
    response_body_size = len(exchange.response_body)
    request_record: dict[str, Any] = {
        "method": exchange.method,
        "url": safe_url,
        "httpVersion": "HTTP/1.1",
        "headers": safe_request_headers,
        "cookies": _cookie_pairs(next((v for k, v in exchange.request_headers.items() if k.lower() == "cookie"), None)),
        "queryString": safe_query,
        "headersSize": -1,
        "bodySize": request_body_size,
    }
    if request_text is not None:
        request_record["postData"] = {"mimeType": request_mime or request_content_type, "text": request_text}
    response_record = {
        "status": exchange.status,
        "statusText": "",
        "httpVersion": "HTTP/1.1",
        "headers": safe_response_headers,
        "cookies": _set_cookie_pairs(next((v for k, v in exchange.response_headers.items() if k.lower() == "set-cookie"), None)),
        "content": {
            "size": response_body_size,
            "mimeType": response_mime or response_content_type,
            **({"text": response_text} if response_text is not None else {}),
        },
        "redirectURL": "",
        "headersSize": -1,
        "bodySize": response_body_size,
    }
    return {
        "startedDateTime": exchange.started_at,
        "time": exchange.elapsed_ms,
        "request": request_record,
        "response": response_record,
        "cache": {},
        "timings": {"send": 0, "wait": exchange.elapsed_ms, "receive": 0},
        "_actor": actor,
        "_fieldAccess": field_access,
    }


async def crawl(
    start_urls: Sequence[str],
    *,
    actor: str,
    profile_root: str | Path,
    har_path: str | Path,
    gateway_sender: GatewaySender,
    headless: bool = True,
    settle_ms: int = 250,
    navigation_timeout_ms: int = 30_000,
) -> Path:
    """Visit explicit start URLs through the gateway and write a redacted HAR.

    One persistent profile is used per actor. All browser requests, including
    redirects, are intercepted and fulfilled by the supplied gateway sender.
    """
    if not actor or not actor.strip():
        raise ValueError("actor label is required")
    if not start_urls:
        raise ValueError("at least one start URL is required")
    if settle_ms < 0 or navigation_timeout_ms <= 0:
        raise ValueError("settle_ms must be non-negative and navigation_timeout_ms must be positive")
    normalized_urls = []
    for url in start_urls:
        parsed = urlsplit(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError(f"capture URL must be absolute HTTP(S): {url!r}")
        normalized_urls.append(url)

    exchanges: list[CaptureExchange] = []
    field_access_by_url: dict[str, set[str]] = {}
    output = Path(har_path)
    output.parent.mkdir(parents=True, exist_ok=True)

    from .launcher import launch_capture

    async with launch_capture(
        actor,
        profile_root,
        gateway_sender=gateway_sender,
        on_exchange=exchanges.append,
        headless=headless,
    ) as context:
        context.set_default_navigation_timeout(navigation_timeout_ms)
        for url in normalized_urls:
            page = await context.new_page()
            try:
                await page.goto(url, wait_until="domcontentloaded", timeout=navigation_timeout_ms)
                if settle_ms:
                    await page.wait_for_timeout(settle_ms)
                access_map = await page.evaluate(
                    "window.__field_access__ ? window.__field_access__.snapshot() : {}"
                )
                if isinstance(access_map, dict):
                    for response_url, fields in access_map.items():
                        if isinstance(response_url, str) and isinstance(fields, list):
                            field_access_by_url.setdefault(response_url, set()).update(
                                str(field) for field in fields if isinstance(field, str)
                            )
            except asyncio.CancelledError:
                raise
            except Exception:
                with log_context(actor=actor):
                    logger.exception("capture action_failure: page navigation failed host=%s", urlsplit(url).hostname)
                raise
            finally:
                await page.close()

    entries = []
    for exchange in exchanges:
        access = sorted(field_access_by_url.get(exchange.url, set()))
        entries.append(_har_entry(exchange, actor=actor, field_access=access))
    document = {
        "log": {
            "version": "1.2",
            "creator": {"name": "HK261 Capture", "version": "1.0"},
            "entries": entries,
        }
    }
    output.write_text(json.dumps(document, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    with log_context(actor=actor):
        logger.info("capture completed pages=%d exchanges=%d har=%s", len(normalized_urls), len(entries), output.name)
    return output


__all__ = [
    "CaptureResponse",
    "GatewaySender",
    "crawl",
    "make_gateway_route",
    "safety_gateway_sender",
]
