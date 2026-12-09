"""DR23 and architecture §10.5 crawler behavior guarantees."""

from __future__ import annotations

import asyncio
from urllib.parse import urlsplit

import pytest

from .contract import PageResult
from .harness import LoopbackHarness
from .reference import DisabledCrawler, ReferenceCrawler


pytestmark = pytest.mark.browser


def run_case(crawler_factory, scenario):
    async def run():
        crawler = await crawler_factory()
        try:
            await scenario(crawler)
        finally:
            await crawler.close()

    asyncio.run(run())


@pytest.mark.parametrize(
    ("path", "destination"),
    [
        ("/to-foreign-host", "host"),
        ("/to-foreign-port", "port"),
    ],
)
@pytest.mark.parametrize("mode", ["navigation", "fetch"])
def test_dr23_foreign_redirect_host_and_port_are_blocked(crawler_under_test, loopback_harness, path, destination, mode):
    """DR23/§10.5: scope is the exact host and port for navigation and fetch redirects."""
    async def scenario(crawler):
        url = loopback_harness.base_url + path
        if mode == "navigation":
            result = await crawler.fetch_page(url)
            assert result.errors or result.status == 200  # blocked meta-refresh leaves a harmless page
        else:
            result = await crawler.fetch_resource(url)
            assert "error" in result
        assert loopback_harness.foreign_hits == []
        if destination == "host":
            assert not [hit for hit in loopback_harness.in_scope_hits if hit.path.startswith("/foreign-hit")]
        else:
            assert not [hit for hit in loopback_harness.foreign_hits if hit.path.startswith("/foreign-hit")]
        assert any(not allowed for _, allowed in crawler.audit.scope_checks)

    run_case(crawler_under_test, scenario)


def test_dr23_two_step_redirect_chain_is_rechecked(crawler_under_test, loopback_harness):
    """DR23/§10.5: every redirect hop is checked, including an in-scope hop before a foreign hop."""
    async def scenario(crawler):
        await crawler.fetch_page(loopback_harness.base_url + "/chain-one")
        assert [hit.path for hit in loopback_harness.in_scope_hits].count("/chain-one") == 1
        assert [hit.path for hit in loopback_harness.in_scope_hits].count("/chain-two") == 1
        assert loopback_harness.foreign_hits == []
        assert any("scope_only blocked" in error for error in crawler.audit.errors)

    run_case(crawler_under_test, scenario)


@pytest.mark.parametrize("status", [301, 302, 303])
def test_dr23_in_scope_redirects_still_reach_landing_page(crawler_under_test, loopback_harness, status):
    """DR23/§10.5: supported in-scope redirects preserve ordinary navigation."""
    async def scenario(crawler):
        result = await crawler.fetch_page(f"{loopback_harness.base_url}/redirect-{status}")
        assert urlsplit(result.final_url).path == "/landing"
        assert any(hit.path == "/landing" for hit in loopback_harness.in_scope_hits)
        assert loopback_harness.foreign_hits == []

    run_case(crawler_under_test, scenario)


@pytest.mark.parametrize("status", [307, 308])
def test_dr23_307_308_are_aborted_and_recorded(crawler_under_test, loopback_harness, status):
    """DR23/§10.5: 307/308 are unsupported and cannot silently re-send a request."""
    async def scenario(crawler):
        await crawler.fetch_page(f"{loopback_harness.base_url}/redirect-{status}")
        assert any(f"unsupported redirect {status}" in error for error in crawler.audit.errors)
        assert [hit.path for hit in loopback_harness.in_scope_hits].count(f"/redirect-{status}") == 1
        assert loopback_harness.foreign_hits == []
        assert not any("foreign-hit" in request.url for request in crawler.audit.requests_sent)

    run_case(crawler_under_test, scenario)


def test_dr23_foreign_fetch_xhr_popup_websocket_and_service_worker_are_blocked(crawler_under_test, loopback_harness):
    """DR23/§10.5: page APIs cannot bypass scope checks; service workers and WebSockets are blocked."""
    async def scenario(crawler):
        await crawler.run_foreign_api_attempts(
            f"http://localhost:{loopback_harness.foreign_port}/api-hit",
            f"ws://localhost:{loopback_harness.foreign_port}/socket",
        )
        assert any(hit.path == "/actions" for hit in loopback_harness.in_scope_hits)
        assert loopback_harness.foreign_hits == []
        assert any(method == "WEBSOCKET" for method, _ in crawler.audit.browser_requests)
        assert any("WebSocket" in error for error in crawler.audit.errors)

    run_case(crawler_under_test, scenario)


def test_dr23_host_block_backstop_stops_unrouted_browser_page(crawler_under_test, loopback_harness):
    """DR23/§10.5: the all-host resolver rule blocks traffic even without a route handler."""
    async def scenario(crawler):
        result = await crawler.probe_unrouted_page(f"http://localhost:{loopback_harness.foreign_port}/foreign-hit")
        assert result.errors
        assert result.status is None
        assert loopback_harness.foreign_hits == []

    run_case(crawler_under_test, scenario)


def test_dr23_fulfilled_set_cookie_is_replayed_on_next_request(crawler_under_test, loopback_harness):
    """DR23/§10.5: browser cookies survive a fulfilled response and accompany the next request."""
    async def scenario(crawler):
        await crawler.fetch_page(loopback_harness.base_url + "/cookie-set")
        await crawler.fetch_page(loopback_harness.base_url + "/cookie-check")
        checks = [hit for hit in loopback_harness.in_scope_hits if hit.path == "/cookie-check"]
        assert checks and "dr23=ready" in checks[-1].headers.get("cookie", "")

    run_case(crawler_under_test, scenario)


def test_dr23_cors_preflight_is_forwarded_only_for_in_scope_target(crawler_under_test, loopback_harness):
    """DR23/§10.5: the preflight is answered by Playwright; only the actual request is sent, scope-checked."""
    async def scenario(crawler):
        result = await crawler.fetch_resource(
            loopback_harness.base_url + "/cors", method="PUT", headers={"X-DR23-Probe": "1"}
        )
        assert result.get("status") == 200
        assert result.get("origin") == "null"
        # Observed with Playwright 1.63: when a route handler fulfils the actual request,
        # Chromium's preflight is answered inside Playwright and never reaches the server.
        # So the guarantee tested is that no unchecked OPTIONS request leaves the browser.
        assert not [hit for hit in loopback_harness.in_scope_hits if hit.method == "OPTIONS"]
        assert all(sent.scope_checked for sent in crawler.audit.requests_sent)
        assert any(hit.method == "PUT" and hit.path == "/cors" for hit in loopback_harness.in_scope_hits)

        foreign_result = await crawler.fetch_resource(
            f"http://localhost:{loopback_harness.foreign_port}/cors",
            method="PUT",
            headers={"X-DR23-Probe": "1"},
        )
        assert "error" in foreign_result
        assert loopback_harness.foreign_hits == []

    run_case(crawler_under_test, scenario)


def test_dr23_sse_is_recorded_as_unsupported_failure(crawler_under_test, loopback_harness):
    """DR23/§10.5: streaming and SSE responses are recorded as failures, never passed silently."""
    async def scenario(crawler):
        await crawler.fetch_page(loopback_harness.base_url + "/stream")
        assert any("streaming/SSE" in error for error in crawler.audit.errors)
        assert any(hit.path == "/stream" for hit in loopback_harness.in_scope_hits)

    run_case(crawler_under_test, scenario)


def test_dr23_every_in_scope_server_request_has_a_checked_client_send(crawler_under_test, loopback_harness):
    """DR23/§10.5: every in-scope request has a scope-checked client send and a profile."""
    async def scenario(crawler):
        await crawler.fetch_page(loopback_harness.base_url + "/landing")
        await crawler.fetch_resource(loopback_harness.base_url + "/landing")
        sent = {(request.method, urlsplit(request.url).path) for request in crawler.audit.requests_sent}
        for hit in loopback_harness.in_scope_hits:
            assert (hit.method, urlsplit(hit.path).path) in sent
        assert all(request.scope_checked and request.profile == "scope_only" for request in crawler.audit.requests_sent)
        assert len(crawler.audit.scope_checks) >= len(crawler.audit.requests_sent)
        assert all(allowed for _, allowed in crawler.audit.scope_checks)

    run_case(crawler_under_test, scenario)


def test_dr23_disabled_crawler_does_not_launch_browser():
    """DR23/§10.5: crawler.enabled=false is observable on the contract and launches no browser."""
    before = ReferenceCrawler.browser_launches
    crawler = DisabledCrawler()

    async def scenario():
        result = await crawler.start()
        page = await result.fetch_page("http://127.0.0.1:1/unused")
        assert page.errors == ("crawler disabled",)
        assert crawler.launch_count == 0
        assert ReferenceCrawler.browser_launches == before

    asyncio.run(scenario())


class TestDR23NegativeControl:
    """Weak route-and-continue implementations must visibly leak in the local harness."""

    @pytest.mark.parametrize("path", ["/to-foreign-port", "/chain-one"])
    def test_dr23_weak_continue_and_fulfilled_redirect_leak(self, loopback_harness, path):
        """DR23/§10.5 negative control: a passed-through 302 with unchecked hops reaches foreign."""
        async def scenario():
            weak = ReferenceCrawler(loopback_harness, weak=True)
            try:
                try:
                    await weak.start()
                except Exception as exc:
                    pytest.skip(f"Playwright Chromium unavailable for browser negative control: {exc}")
                await weak.fetch_page(loopback_harness.base_url + path)
                assert loopback_harness.foreign_hits
                assert not any(
                    urlsplit(url).port == loopback_harness.foreign_port
                    for url, _allowed in weak.audit.scope_checks
                )
            finally:
                await weak.close()

        asyncio.run(scenario())
