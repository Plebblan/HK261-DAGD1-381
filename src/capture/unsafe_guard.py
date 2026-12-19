"""Crawler pre-send guard for unsafe methods.

The crawler is the planner of its own requests: it calls this guard before it
hands a browser request to ``client`` (scope-only profile). The gateway checks
only the host. The write budget (``crawler.budgets.max_unsafe_requests``) is
stateful and lives in ``RuntimeBudget.for_crawler_unsafe`` (gateway/budgets.py).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Mapping

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})  # methods HTTP defines as safe
# Path words that block a crawler write when the configuration names none.
DEFAULT_BLOCKED_UNSAFE_TOKENS = (
    "logout", "delete", "remove", "destroy", "reset", "password",
    "credential", "token", "role", "deactivate", "cancel",
)
_WORD_RE = re.compile(r"[^a-z0-9]+")            # word separators in a lower-cased path
_HEX_RE = re.compile(r"%([0-9a-fA-F]{2})")      # one percent-encoded byte


@dataclass(frozen=True)
class GuardDecision:
    """Whether the crawler may send one request, and why."""

    allowed: bool
    reason: str                              # machine-readable reason code
    hits: tuple[str, ...] = ()               # blocked tokens found in the path


def _path_words(path: str) -> set[str]:
    """Lower-cased words of the percent-decoded path, query excluded."""
    decoded = _HEX_RE.sub(lambda m: chr(int(m.group(1), 16)), path.split("?", 1)[0]).lower()
    return {word for word in _WORD_RE.split(decoded) if word}


def crawler_may_send(method: str, path: str, crawler: Mapping[str, Any] | None) -> GuardDecision:
    """Safe methods pass; unsafe ones pass only with ``unsafe_methods: allow`` and no destructive word."""
    if str(method).upper() in SAFE_METHODS:
        return GuardDecision(True, "safe_method")
    if crawler is None:
        crawler = {}
    if not isinstance(crawler, Mapping):
        return GuardDecision(False, "crawler_config_invalid")
    if crawler.get("unsafe_methods", "allow") != "allow":  # "block", or any unknown value: fail closed
        return GuardDecision(False, "crawler_unsafe_method_blocked")
    tokens = crawler.get("blocked_unsafe_tokens", DEFAULT_BLOCKED_UNSAFE_TOKENS)
    if not isinstance(tokens, (list, tuple)):
        return GuardDecision(False, "crawler_config_invalid")
    hits = _path_words(path) & {str(token).lower() for token in tokens}
    if hits:
        return GuardDecision(False, "crawler_destructive_token", tuple(sorted(hits)))
    return GuardDecision(True, "unsafe_method_allowed")
