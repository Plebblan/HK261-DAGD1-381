"""Transport-independent Safety Gateway policy decision function."""
from __future__ import annotations

import re
from typing import Any, Mapping

from src.common.types import GatewayRequest, VerdictRecord


_HEX_RE = re.compile(r"%([0-9a-fA-F]{2})")
_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})  # RFC 9110 §9.2.1
# Default destructive-token list for crawler writes (in-depth §12, DR37).
DEFAULT_BLOCKED_UNSAFE_TOKENS = (
    "logout", "delete", "remove", "destroy", "reset", "password",
    "credential", "token", "role", "deactivate", "cancel",
)
_WORD_RE = re.compile(r"[^a-z0-9]+")


def _decode_percent_segment(segment: str) -> str:
    return _HEX_RE.sub(lambda m: chr(int(m.group(1), 16)), segment)


def canonical_path(path: str) -> str:
    """Validate and normalize URL path shape without rewriting encoded characters."""
    raw = str(path).split("?", 1)[0]
    if "#" in raw:
        raise ValueError("fragment in path is not allowed")
    if raw.startswith("//"):
        raise ValueError("leading double slash in path is not allowed")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise ValueError("control character in path")
    if chr(92) in raw:
        raise ValueError("invalid request path")
    idx = 0
    while idx < len(raw):
        if raw[idx] == "%":
            if idx + 2 >= len(raw):
                raise ValueError("incomplete percent encoding")
            hex_part = raw[idx + 1 : idx + 3]
            try:
                byte_val = int(hex_part, 16)
            except ValueError as exc:
                raise ValueError("invalid percent encoding") from exc
            if byte_val == 0x25:
                raise ValueError("double encoding is not allowed")
            if byte_val < 0x20 or byte_val == 0x7F:
                raise ValueError("encoded control character or NUL in path")
            if byte_val in (0x2F, 0x5C):
                raise ValueError("encoded path separator is not allowed")
            idx += 3
        else:
            idx += 1

    value = "/" + raw.strip("/")
    for segment in value.split("/"):
        if not segment:
            continue
        decoded = _decode_percent_segment(segment)
        if decoded in {".", ".."}:
            raise ValueError("path traversal is not allowed")
    return value or "/"


def match_path_template(template: str, actual: str) -> bool:
    """Match OpenAPI parameter segments without crossing path separators."""
    expected = canonical_path(template).split("/")
    received = canonical_path(actual).split("/")
    if len(expected) != len(received):
        return False
    for expected_segment, actual_segment in zip(expected, received):
        if expected_segment.startswith("{") and expected_segment.endswith("}") and len(expected_segment) > 2:
            if not actual_segment:
                return False
        elif expected_segment != actual_segment:
            return False
    return True


def _host(value: str) -> str:
    return str(value).strip().lower().rstrip(".")


def _host_matches(request_host: str, configured_host: str) -> bool:
    return _host(request_host) == _host(configured_host)


def _approved(request: GatewayRequest, patterns: list[dict[str, Any]]) -> bool:
    for pattern in patterns:
        if not isinstance(pattern, dict):
            continue
        pattern_method = str(pattern.get("method", "")).strip().upper()
        if not pattern_method or pattern_method == "*" or pattern_method != request.method.upper():
            continue
        pattern_path = str(pattern.get("path", "")).strip()
        if not pattern_path or pattern_path == "*":
            continue
        try:
            if not match_path_template(pattern_path, request.path):
                continue
        except ValueError:
            continue
        actor = pattern.get("actor")
        if actor is not None and actor != request.actor:
            continue
        if pattern.get("host") and not _host_matches(request.host, str(pattern["host"])):
            continue
        return True
    return False


def _path_words(path: str) -> set[str]:
    decoded = _decode_percent_segment(path).lower()
    return {word for word in _WORD_RE.split(decoded) if word}


def _crawler_unsafe_verdict(path: str, cfg: Mapping[str, Any], data: Mapping[str, Any]) -> VerdictRecord | None:
    """DR37 guard for unsafe methods under ``scope_only``; ``None`` means no block.

    The write budget (``crawler.budgets.max_unsafe_requests``) is stateful and is
    applied by the caller with ``RuntimeBudget.for_crawler_unsafe`` (budgets.py).
    """
    crawler = cfg.get("crawler", data.get("crawler")) or {}
    if not isinstance(crawler, Mapping):
        return VerdictRecord(action="blocked", reason="crawler_config_invalid")
    mode = crawler.get("unsafe_methods", "allow")
    if mode != "allow":  # "block", or any unknown value: fail closed
        return VerdictRecord(action="blocked", reason="crawler_unsafe_method_blocked")
    tokens = crawler.get("blocked_unsafe_tokens", DEFAULT_BLOCKED_UNSAFE_TOKENS)
    if not isinstance(tokens, (list, tuple)):
        return VerdictRecord(action="blocked", reason="crawler_config_invalid")
    hits = _path_words(path) & {str(token).lower() for token in tokens}
    if hits:
        return VerdictRecord(action="blocked", reason="crawler_destructive_token",
                             tags=tuple(sorted(hits)))
    return None


def _scope_allows_destructiveness(
    destructiveness: str,
    cfg: Mapping[str, Any],
    data: Mapping[str, Any],
) -> bool:
    stage = cfg.get("approval_stage", data.get("approval_stage"))
    scopes = cfg.get("approval_scopes", data.get("approval_scopes"))
    if not isinstance(stage, str) or not stage or not isinstance(scopes, Mapping):
        return False
    allowed = scopes.get(stage)
    if not isinstance(allowed, (list, tuple, set)):
        return False
    return destructiveness in allowed


def decide(
    request: GatewayRequest,
    *,
    allowlist: Mapping[str, Any] | list[dict[str, Any]] | None = None,
    config: Mapping[str, Any] | None = None,
    profile: str = "strict",
) -> VerdictRecord:
    """Evaluate one outbound request; performs no network I/O."""
    if profile not in {"strict", "scope_only"}:
        return VerdictRecord(action="blocked", reason="unknown_profile")
    if profile == "strict" and not isinstance(allowlist, (dict, list)):
        return VerdictRecord(action="blocked", reason="missing_allowlist")
    data: Mapping[str, Any] = (
        {"entries": allowlist} if isinstance(allowlist, list)
        else (allowlist if isinstance(allowlist, Mapping) else {})
    )
    cfg = config or {}
    method = request.method.upper()
    try:
        path = canonical_path(request.path)
    except ValueError:
        return VerdictRecord(action="blocked", reason="invalid_path")

    if bool(cfg.get("kill_switch", False)):
        return VerdictRecord(action="blocked", reason="kill_switch")

    scope = data.get("scope", cfg.get("scope", {})) or {}
    in_scope = scope.get("in_scope_hosts", [])
    in_scope_match = any(_host_matches(request.host, str(host)) for host in in_scope)
    if profile == "scope_only":
        if not in_scope_match:
            return VerdictRecord(action="blocked", reason="out_of_scope_host")
        if method not in _SAFE_METHODS:
            guard = _crawler_unsafe_verdict(path, cfg, data)
            if guard is not None:
                return guard
        return VerdictRecord(action="forwarded", reason="scope_only_in_scope")

    if not in_scope_match:
        return VerdictRecord(action="blocked", reason="out_of_scope_host")

    matched = None
    for entry in data.get("entries", []):
        if (str(entry.get("method", "")).upper() == method
                and match_path_template(str(entry.get("path", "")), path)):
            matched = entry
            break

    if matched is None:
        for extra in data.get("extra_methods", []):
            if (str(extra.get("method", "")).upper() == method
                    and match_path_template(str(extra.get("path", "")), path)
                    and (not extra.get("host") or _host_matches(request.host, str(extra["host"])))):
                matched = {
                    "id": extra.get("id", "extra_method"),
                    "method": method,
                    "path": extra.get("path"),
                    "allow": True,
                    "destructiveness": extra.get("destructiveness", "unknown"),
                    "tags": ["extra_method"],
                    "source": "config",
                }
                break

    approved_patterns = list(data.get("approved_patterns", cfg.get("approved_patterns", [])))
    pattern_matched = _approved(request, approved_patterns)
    if matched is None:
        policy = data.get("undocumented_policy", cfg.get("undocumented_policy"))
        if policy == "allow_and_flag":
            return VerdictRecord(action="forwarded", reason="undocumented_allow_and_flag",
                                 tags=("undocumented",))
        if policy == "hold" and pattern_matched and _scope_allows_destructiveness("unknown", cfg, data):
            return VerdictRecord(action="forwarded", reason="pre_approved_undocumented",
                                 allowlist_rule="approved_pattern", tags=("undocumented",))
        return VerdictRecord(action="blocked", reason="undocumented_operation")

    if matched.get("allow") is False:
        return VerdictRecord(action="blocked", reason="operation_disabled",
                             allowlist_rule=matched.get("id"))

    destructiveness = matched.get("destructiveness", "unknown")
    tags = tuple(matched.get("tags", []))
    safe_method = method in _SAFE_METHODS
    needs_approval = not safe_method or destructiveness != "read"
    approved = pattern_matched and _scope_allows_destructiveness(destructiveness, cfg, data)
    if needs_approval and not approved:
        # A safe method is gated only because its effect is not known to be a read.
        reason = "write_requires_approval" if not safe_method else "approval_required"
        return VerdictRecord(action="blocked", reason=reason,
                             allowlist_rule=matched.get("id"), tags=tags)

    if cfg.get("dry_run", data.get("dry_run", False)):
        return VerdictRecord(action="dry_run", reason="policy_permitted",
                             allowlist_rule=matched.get("id"), tags=tags)
    return VerdictRecord(action="forwarded", reason="allowlisted_operation",
                         allowlist_rule=matched.get("id"), tags=tags)
