"""DR37 crawler guard, now the crawler's own pre-send check (DR44)."""

import pytest

from src.capture.unsafe_guard import crawler_may_send


@pytest.mark.parametrize("path", ["/logout", "/account/delete", "/api/v2/user/reset-password", "/users/1/role", "/orders/7/Cancel"])
def test_unsafe_methods_on_destructive_tokens_are_refused(path):
    decision = crawler_may_send("POST", path, {})
    assert not decision.allowed and decision.reason == "crawler_destructive_token"


def test_tokens_are_words_not_substrings():
    assert crawler_may_send("POST", "/roles-overview/cancellation-policy", {}).allowed


def test_safe_methods_ignore_tokens():
    assert crawler_may_send("GET", "/logout", {}).allowed


def test_configured_token_list_replaces_default():
    cfg = {"blocked_unsafe_tokens": ["archive"]}
    assert crawler_may_send("POST", "/docs/archive", cfg).reason == "crawler_destructive_token"
    assert crawler_may_send("POST", "/logout", cfg).allowed


def test_block_switch_and_unknown_value_fail_closed():
    assert crawler_may_send("POST", "/search", {"unsafe_methods": "block"}).reason == "crawler_unsafe_method_blocked"
    assert crawler_may_send("GET", "/search", {"unsafe_methods": "block"}).allowed
    assert crawler_may_send("POST", "/search", {"unsafe_methods": "maybe"}).reason == "crawler_unsafe_method_blocked"
    assert crawler_may_send("POST", "/search", ["bad"]).reason == "crawler_config_invalid"
