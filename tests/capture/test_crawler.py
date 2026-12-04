import asyncio
import json
from contextlib import asynccontextmanager

import pytest

from src.capture import crawler
from src.capture.base import CaptureExchange, CaptureResponse


class FakeRequest:
    def __init__(
        self,
        *,
        url="https://api.example.test/items",
        method="GET",
        headers=None,
        body=None,
        resource_type="fetch",
    ):
        self.url = url
        self.method = method
        self.resource_type = resource_type
        self.post_data_buffer = body
        self._headers = headers or {}

    async def all_headers(self):
        return self._headers


class FakeRoute:
    def __init__(self, request):
        self.request = request
        self.fulfilled = None
        self.aborted = None

    async def fulfill(self, **kwargs):
        self.fulfilled = kwargs

    async def abort(self, error_code):
        self.aborted = error_code


def test_gateway_route_sends_and_fulfills_through_gateway():
    request = FakeRequest(
        method="POST",
        headers={"content-type": "application/json"},
        body=b'{"name":"item"}',
    )
    route = FakeRoute(request)
    calls = []
    exchanges = []

    async def sender(method, url, headers, body):
        calls.append((method, url, headers, body))
        return CaptureResponse(201, {"content-type": "application/json"}, b'{"id":"item-1"}')

    handler = crawler.make_gateway_route(sender, on_exchange=exchanges.append)
    asyncio.run(handler(route))

    assert calls == [("POST", request.url, request._headers, request.post_data_buffer)]
    assert route.aborted is None
    assert route.fulfilled == {
        "status": 201,
        "headers": {"content-type": "application/json"},
        "body": b'{"id":"item-1"}',
    }
    assert len(exchanges) == 1
    assert isinstance(exchanges[0], CaptureExchange)
    assert exchanges[0].method == "POST"


@pytest.mark.parametrize(
    ("url", "resource_type", "expected_abort"),
    [
        ("data:text/plain,hello", "other", "blockedbyclient"),
        ("https://api.example.test/socket", "websocket", "blockedbyclient"),
    ],
)
def test_gateway_route_blocks_unsupported_requests(url, resource_type, expected_abort):
    route = FakeRoute(FakeRequest(url=url, resource_type=resource_type))
    sender_calls = []

    async def sender(method, url, headers, body):
        sender_calls.append((method, url, headers, body))
        return CaptureResponse(200, {}, b"")

    asyncio.run(crawler.make_gateway_route(sender)(route))

    assert sender_calls == []
    assert route.aborted == expected_abort
    assert route.fulfilled is None


def test_gateway_route_aborts_when_gateway_sender_fails():
    route = FakeRoute(FakeRequest())

    async def sender(*args):
        raise RuntimeError("gateway unavailable")

    asyncio.run(crawler.make_gateway_route(sender)(route))

    assert route.aborted == "failed"
    assert route.fulfilled is None


def test_har_entry_redacts_credentials_and_keeps_capture_extensions():
    exchange = CaptureExchange(
        started_at="2026-01-02T03:04:05Z",
        elapsed_ms=15.0,
        method="POST",
        url="https://api.example.test/items?access_token=query-secret&view=full",
        request_headers={
            "content-type": "application/json",
            "authorization": "Bearer header-secret",
            "cookie": "session=cookie-secret",
        },
        request_body=b'{"name":"item","password":"body-secret"}',
        status=201,
        response_headers={
            "content-type": "application/json",
            "set-cookie": "session=response-cookie-secret; HttpOnly; Secure",
        },
        response_body=b'{"id":"item-1","token":"response-secret"}',
    )

    entry = crawler._har_entry(exchange, actor="actor-a", field_access=["$.id"])

    serialized = json.dumps(entry)
    assert "query-secret" not in serialized
    assert "header-secret" not in serialized
    assert "cookie-secret" not in serialized
    assert "body-secret" not in serialized
    assert "response-secret" not in serialized
    assert entry["_actor"] == "actor-a"
    assert entry["_fieldAccess"] == ["$.id"]
    assert entry["request"]["postData"]["text"] == '{"name":"item","password":"[REDACTED]"}'
    assert entry["response"]["content"]["text"] == '{"id":"item-1","token":"[REDACTED]"}'
    assert entry["request"]["url"].endswith("?access_token=%5BREDACTED%5D&view=full")
    assert entry["request"]["queryString"] == [
        {"name": "access_token", "value": "[REDACTED]"},
        {"name": "view", "value": "full"},
    ]


def test_crawl_writes_redacted_har_with_actor_and_field_access(
    monkeypatch,
    tmp_path,
):
    api_url = "https://api.example.test/items?access_token=query-secret"
    captured = {}

    class FakePage:
        def __init__(self, context):
            self.context = context
            self.closed = False

        async def goto(self, url, **kwargs):
            self.context.visited.append((url, kwargs))
            request = FakeRequest(
                url=api_url,
                method="GET",
                headers={
                    "authorization": "Bearer header-secret",
                    "cookie": "session=cookie-secret",
                    "content-type": "application/json",
                },
            )
            await self.context.route_handler(FakeRoute(request))

        async def wait_for_timeout(self, _milliseconds):
            return None

        async def evaluate(self, _script):
            return {api_url: ["$.id"]}

        async def close(self):
            self.closed = True

    class FakeContext:
        def __init__(self, gateway_sender, on_exchange):
            self.gateway_sender = gateway_sender
            self.on_exchange = on_exchange
            self.visited = []
            self.route_handler = None
            self.timeout = None
            self.pages = []

        def set_default_navigation_timeout(self, timeout):
            self.timeout = timeout

        async def route(self, _pattern, handler):
            self.route_handler = handler

        async def new_page(self):
            page = FakePage(self)
            self.pages.append(page)
            return page

    @asynccontextmanager
    async def fake_launch_capture(
        actor,
        profile_root,
        *,
        gateway_sender,
        on_exchange,
        headless,
    ):
        context = FakeContext(gateway_sender, on_exchange)
        context.route_handler = crawler.make_gateway_route(
            gateway_sender,
            on_exchange=on_exchange,
        )
        captured.update(
            actor=actor,
            profile_root=profile_root,
            headless=headless,
            context=context,
        )
        yield context

    async def sender(method, url, headers, body):
        assert method == "GET"
        assert url == api_url
        assert headers["authorization"] == "Bearer header-secret"
        assert body is None
        return CaptureResponse(
            200,
            {"content-type": "application/json"},
            b'{"id":"item-1","token":"response-secret"}',
        )

    monkeypatch.setattr("src.capture.launcher.launch_capture", fake_launch_capture)
    output = tmp_path / "capture" / "actor.har"

    result = asyncio.run(
        crawler.crawl(
            ["https://app.example.test/"],
            actor="actor-a",
            profile_root=tmp_path / "profiles",
            har_path=output,
            gateway_sender=sender,
            settle_ms=0,
        )
    )

    document = json.loads(result.read_text(encoding="utf-8"))
    entries = document["log"]["entries"]
    assert result == output
    assert len(entries) == 1
    assert entries[0]["_actor"] == "actor-a"
    assert entries[0]["_fieldAccess"] == ["$.id"]
    assert "query-secret" not in output.read_text(encoding="utf-8")
    assert "header-secret" not in output.read_text(encoding="utf-8")
    assert "cookie-secret" not in output.read_text(encoding="utf-8")
    assert "response-secret" not in output.read_text(encoding="utf-8")
    assert captured["actor"] == "actor-a"
    assert captured["context"].pages[0].closed


def test_crawl_rejects_non_http_urls_before_launching_browser(monkeypatch, tmp_path):
    launched = False

    def fail_if_launched(*args, **kwargs):
        nonlocal launched
        launched = True
        raise AssertionError("browser should not launch for invalid start URL")

    monkeypatch.setattr("src.capture.launcher.launch_capture", fail_if_launched)

    with pytest.raises(ValueError, match="absolute HTTP"):
        asyncio.run(
            crawler.crawl(
                ["file:///tmp/page.html"],
                actor="actor-a",
                profile_root=tmp_path / "profiles",
                har_path=tmp_path / "capture.har",
                gateway_sender=lambda *args: None,
            )
        )

    assert not launched
