"""Playwright reference implementation for the DR23 behavior contract.

This is deliberately test-only. It models the required client-mediated path and
does not import or exercise the incomplete implementation in ``src/capture``.
"""

from __future__ import annotations

import asyncio
import os
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin, urlsplit

from .contract import CrawlAudit, PageResult, SentRequest
from .harness import LoopbackHarness


REDIRECTS = {301, 302, 303, 307, 308}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


@dataclass(frozen=True)
class _UpstreamResponse:
    status: int
    headers: dict[str, str]
    body: bytes


def _port(parts) -> int:
    return parts.port or (443 if parts.scheme.lower() == "https" else 80)


class ReferenceCrawler:
    """Route every browser HTTP request through a checked stand-in sender."""

    browser_launches = 0

    def __init__(self, harness: LoopbackHarness, *, enabled: bool = True, weak: bool = False) -> None:
        self.harness = harness
        self.enabled = enabled
        self.weak = weak
        self.audit = CrawlAudit()
        self._playwright: Any = None
        self._browser: Any = None
        self._context: Any = None
        self._page: Any = None
        self._page_errors: list[str] = []
        self._opener = urllib.request.build_opener(_NoRedirect())
        self.launch_count = 0

    async def start(self) -> "ReferenceCrawler":
        if not self.enabled:
            return self
        try:
            from playwright.async_api import async_playwright
        except ImportError as exc:
            raise RuntimeError("Playwright is not installed") from exc
        self._playwright = await async_playwright().start()
        options: dict[str, Any] = {"headless": True}
        if not self.weak:
            options["args"] = ["--host-resolver-rules=MAP * ~NOTFOUND"]
        try:
            self._browser = await self._playwright.chromium.launch(**options)
        except Exception:
            await self._playwright.stop()
            self._playwright = None
            raise
        type(self).browser_launches += 1
        self.launch_count += 1
        self._context = await self._browser.new_context(service_workers="block")
        await self._context.route("**/*", self._route)
        if hasattr(self._context, "route_web_socket"):
            await self._context.route_web_socket("**/*", self._route_web_socket)
        self._page = await self._context.new_page()
        self._watch_page(self._page)
        return self

    def _watch_page(self, page: Any) -> None:
        page.on("requestfailed", lambda request: self._page_errors.append(
            f"request failed: {request.url} ({request.failure or 'aborted'})"
        ))
        page.on("pageerror", lambda error: self._page_errors.append(f"page error: {error}"))

    def _in_scope(self, url: str) -> bool:
        parsed = urlsplit(url)
        return (
            parsed.scheme.lower() in {"http", "https"}
            and (parsed.hostname or "").lower() == "127.0.0.1"
            and _port(parsed) == self.harness.scope_port
        )

    def _check(self, method: str, url: str) -> bool:
        allowed = self._in_scope(url)
        self.audit.scope_checks.append((url, allowed))
        if not allowed:
            self.audit.errors.append(f"scope_only blocked {method} {url}")
        return allowed

    def _send(self, method: str, url: str, headers: dict[str, str], body: bytes | None) -> _UpstreamResponse:
        request_headers = {
            key: value for key, value in headers.items()
            if key.lower() not in {"host", "connection", "content-length", "accept-encoding"}
        }
        request = urllib.request.Request(url, data=body, headers=request_headers, method=method)
        self.audit.requests_sent.append(SentRequest(method, url, "scope_only", True))
        try:
            response = self._opener.open(request, timeout=3)
        except urllib.error.HTTPError as error:
            response = error
        try:
            response_headers = {key.lower(): value for key, value in response.headers.items()}
            status = int(response.code)
            if response_headers.get("content-type", "").lower().startswith("text/event-stream"):
                return _UpstreamResponse(status, response_headers, b"")
            payload = response.read(2_000_001)
            return _UpstreamResponse(status, response_headers, payload)
        finally:
            response.close()

    async def _route(self, route: Any) -> None:
        request = route.request
        url, method = request.url, request.method.upper()
        self.audit.browser_requests.append((method, url))

        # Negative control: check the initial URL, then pass the 302 through.
        # Redirect hops are deliberately continued without another scope check.
        if self.weak:
            if request.redirected_from is not None:
                self.audit.scope_checks.append((url, False))
                await route.continue_()
                return
            if not self._check(method, url):
                await route.abort()
                return
            response = await asyncio.to_thread(self._send, method, url, await request.all_headers(), request.post_data_buffer)
            if response.status in REDIRECTS:
                await route.fulfill(status=response.status, headers=response.headers, body=response.body)
            else:
                await route.fulfill(status=response.status, headers=response.headers, body=response.body)
            return

        if not self._check(method, url):
            await route.abort()
            return
        headers = await request.all_headers()
        body = request.post_data_buffer
        is_document = request.resource_type == "document"

        # Document redirects use a fulfilled refresh page, so Chromium makes
        # the next hop as a fresh browser request and re-enters this handler.
        if is_document:
            try:
                response = await asyncio.to_thread(self._send, method, url, headers, body)
            except Exception as exc:
                self.audit.errors.append(f"upstream request failed: {url}: {exc}")
                await route.abort()
                return
            if response.headers.get("content-type", "").lower().startswith("text/event-stream"):
                self.audit.errors.append(f"unsupported streaming/SSE response: {url}")
                await route.abort()
                return
            if response.status in REDIRECTS:
                if response.status in {307, 308}:
                    self.audit.errors.append(f"unsupported redirect {response.status}: {url}")
                    await route.abort()
                    return
                location = response.headers.get("location")
                target = urljoin(url, location or "")
                self.audit.browser_requests.append((method, target))
                if not location or not self._check(method, target):
                    await route.abort()
                    return
                page = (
                    "<!doctype html><meta http-equiv=\"refresh\" content=\"0;url="
                    + target.replace("&", "&amp;").replace('"', "&quot;")
                    + "\"><title>Following in-scope redirect</title>"
                )
                await route.fulfill(status=200, content_type="text/html; charset=utf-8", body=page)
                return
            await route.fulfill(status=response.status, headers=response.headers, body=response.body)
            return

        # Fetch/XHR redirects are followed by this checked sender, not by the
        # browser. Each hop is checked before it is sent upstream.
        current_url, current_method, current_body = url, method, body
        for _ in range(10):
            try:
                response = await asyncio.to_thread(self._send, current_method, current_url, headers, current_body)
            except Exception as exc:
                self.audit.errors.append(f"upstream request failed: {current_url}: {exc}")
                await route.abort()
                return
            content_type = response.headers.get("content-type", "").lower()
            if content_type.startswith("text/event-stream"):
                self.audit.errors.append(f"unsupported streaming/SSE response: {current_url}")
                await route.abort()
                return
            if response.status not in REDIRECTS:
                await route.fulfill(status=response.status, headers=response.headers, body=response.body)
                return
            if response.status in {307, 308}:
                self.audit.errors.append(f"unsupported redirect {response.status}: {current_url}")
                await route.abort()
                return
            location = response.headers.get("location")
            target = urljoin(current_url, location or "")
            self.audit.browser_requests.append((current_method, target))
            if not location or not self._check(current_method, target):
                await route.abort()
                return
            if response.status == 303 or (response.status in {301, 302} and current_method not in {"GET", "HEAD"}):
                current_method, current_body = "GET", None
            current_url = target
        self.audit.errors.append(f"redirect limit exceeded: {url}")
        await route.abort()

    async def _route_web_socket(self, websocket: Any) -> None:
        url = websocket.url
        self.audit.browser_requests.append(("WEBSOCKET", url))
        allowed = self._check("WEBSOCKET", url)
        self.audit.errors.append(f"unsupported WebSocket blocked: {url}")
        await websocket.close(code=1008 if not allowed else 1003, reason="WebSockets unsupported by DR23 crawler")

    async def fetch_page(self, url: str) -> PageResult:
        if not self.enabled:
            return PageResult(url, None, ("crawler disabled",))
        if self._page is None:
            raise RuntimeError("start the reference crawler before fetching")
        self._page_errors.clear()
        status: int | None = None
        try:
            response = await self._page.goto(url, wait_until="domcontentloaded", timeout=5000)
            status = response.status if response is not None else None
            await self._page.wait_for_timeout(75)
        except Exception as exc:
            self._page_errors.append(str(exc))
        return PageResult(self._page.url, status, tuple(self._page_errors))

    async def fetch_resource(
        self, url: str, *, method: str = "GET", headers: dict[str, str] | None = None
    ) -> dict[str, object]:
        if not self.enabled:
            return {"error": "crawler disabled"}
        if self._page is None:
            raise RuntimeError("start the reference crawler before fetching")
        if headers and any(key.lower() == "x-dr23-probe" for key in headers):
            # An opaque data origin forces a real CORS preflight against the
            # in-scope loopback service while keeping the driver page offline.
            await self._page.goto("data:text/html,<title>DR23 CORS driver</title>")
        elif not self._page.url.startswith(self.harness.base_url):
            await self._page.goto(self.harness.base_url + "/blank", wait_until="domcontentloaded", timeout=5000)
        return await self._page.evaluate(
            """async ({url, method, headers}) => {
                try {
                  const response = await fetch(url, {method, headers, body: method === 'GET' || method === 'HEAD' ? undefined : '{}'});
                  return {status: response.status, body: await response.text(), origin: location.origin};
                } catch (error) { return {error: String(error)}; }
            }""",
            {"url": url, "method": method, "headers": headers or {}},
        )

    async def run_foreign_api_attempts(self, foreign_url: str, websocket_url: str) -> None:
        if self._page is None:
            raise RuntimeError("start the reference crawler before fetching")
        await self._page.goto(self.harness.base_url + "/actions", wait_until="domcontentloaded", timeout=5000)
        await self._page.wait_for_timeout(250)

    async def probe_unrouted_page(self, url: str) -> PageResult:
        """Try a page in a context without routing; the browser backstop must stop it."""
        if self._browser is None:
            raise RuntimeError("start the reference crawler before fetching")
        context = await self._browser.new_context(service_workers="block")
        page = await context.new_page()
        errors: list[str] = []
        page.on("requestfailed", lambda request: errors.append(request.failure or "request failed"))
        status: int | None = None
        try:
            response = await page.goto(url, wait_until="domcontentloaded", timeout=3000)
            status = response.status if response is not None else None
        except Exception as exc:
            errors.append(str(exc))
        final_url = page.url
        await context.close()
        return PageResult(final_url, status, tuple(errors))

    async def close(self) -> None:
        if self._context is not None:
            await self._context.close()
        if self._browser is not None:
            await self._browser.close()
        if self._playwright is not None:
            await self._playwright.stop()
        self._context = self._browser = self._playwright = self._page = None


class DisabledCrawler:
    """Contract object proving a disabled crawl does not start Chromium."""

    def __init__(self) -> None:
        self.audit = CrawlAudit()
        self.launch_count = 0

    async def start(self) -> "DisabledCrawler":
        return self

    async def fetch_page(self, url: str) -> PageResult:
        return PageResult(url, None, ("crawler disabled",))

    async def close(self) -> None:
        return None


def selected_crawler(harness: LoopbackHarness):
    """Default to the reference; TODO: load the real client adapter by env var later."""
    implementation = os.environ.get("DR23_CRAWLER_UNDER_TEST", "reference")
    if implementation == "reference":
        return ReferenceCrawler(harness)
    if implementation == "real":
        raise NotImplementedError(
            "TODO: wire the real client-backed crawler adapter when client and gateway proxy exist"
        )
    raise ValueError("DR23_CRAWLER_UNDER_TEST must be 'reference' or 'real'")
