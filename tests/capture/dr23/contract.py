"""Small test contract shared by the reference and future crawler adapters."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol


@dataclass(frozen=True)
class PageResult:
    final_url: str
    status: int | None
    errors: tuple[str, ...] = ()


@dataclass(frozen=True)
class SentRequest:
    method: str
    url: str
    profile: str
    scope_checked: bool


@dataclass
class CrawlAudit:
    requests_sent: list[SentRequest] = field(default_factory=list)
    browser_requests: list[tuple[str, str]] = field(default_factory=list)
    scope_checks: list[tuple[str, bool]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


class CrawlerUnderTest(Protocol):
    audit: CrawlAudit

    async def fetch_page(self, url: str) -> PageResult: ...

    async def fetch_resource(
        self, url: str, *, method: str = "GET", headers: dict[str, str] | None = None
    ) -> dict[str, object]: ...

    async def run_foreign_api_attempts(self, foreign_url: str, websocket_url: str) -> None: ...

    async def probe_unrouted_page(self, url: str) -> PageResult: ...

    async def close(self) -> None: ...
