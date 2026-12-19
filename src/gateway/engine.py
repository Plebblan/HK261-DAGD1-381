"""Transport-independent Safety Gateway policy decision function.

The gateway only keeps requests in
scope (host:port, method + path against the allowlist), nothing else. Whether
an operation may be sent is decided by the stage planner before the request
reaches the gateway (``src/inference/send_policy.py``; crawler:
``src/capture/unsafe_guard.py``); kill switch, dry run, request cap and audit
are ``client`` and run control.
"""
from __future__ import annotations

import re
from typing import Any, Mapping

from src.common.types import GatewayRequest, VerdictRecord


_HEX_RE = re.compile(r"%([0-9a-fA-F]{2})")      # one percent-encoded byte


def _decode_percent_segment(segment: str) -> str:
    """Percent-decode one path segment."""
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
    """Host in comparable form: trimmed, lower-case, no trailing dot."""
    return str(value).strip().lower().rstrip(".")


def _host_matches(request_host: str, configured_host: str) -> bool:
    """Exact host match after normalization; no wildcards."""
    return _host(request_host) == _host(configured_host)


def _excluded(method: str, path: str, entry: Mapping[str, Any] | None, excluded: Any) -> bool:
    """``excluded_operations`` keys are an ``operation_id`` or ``"METHOD /path"``.

    A ``"METHOD /path"`` key also excludes an undocumented request, so an exclusion
    holds even under ``undocumented_policy: allow_and_flag``.
    """
    op_ids = {str(entry.get("operation_id") or entry.get("id") or "")} if entry else set()
    for item in excluded or ():
        key = str(item).strip()
        if key in op_ids:
            return True
        item_method, _, item_path = key.partition(" ")
        if item_path and item_method.upper() == method:
            try:
                if match_path_template(item_path.strip(), path):
                    return True
            except ValueError:
                continue
    return False


def decide(
    request: GatewayRequest,
    *,
    allowlist: Mapping[str, Any] | list[dict[str, Any]] | None = None,
    profile: str = "strict",
) -> VerdictRecord:
    """Is this request in scope? Pure; no network I/O; reads only the allowlist.

    Checks, in order: unknown profile; allowlist present (``strict``);
    canonical path; host and port in scope (``scope_only`` stops here);
    method and path match an entry, then ``extra_methods``, and the operation is
    not in ``excluded_operations``; otherwise ``undocumented_policy``.
    Nothing else: the kill switch, dry run, request cap and audit belong to
    ``client`` and run control, and whether an operation may be sent belongs to
    the stage's send policy.
    """
    if profile not in {"strict", "scope_only"}:
        return VerdictRecord(action="blocked", reason="unknown_profile")
    if profile == "strict" and not isinstance(allowlist, (dict, list)):
        return VerdictRecord(action="blocked", reason="missing_allowlist")
    data: Mapping[str, Any] = (
        {"entries": allowlist} if isinstance(allowlist, list)
        else (allowlist if isinstance(allowlist, Mapping) else {})
    )
    method = request.method.upper()
    try:
        path = canonical_path(request.path)
    except ValueError:
        return VerdictRecord(action="blocked", reason="invalid_path")

    scope = data.get("scope") or {}
    in_scope = any(_host_matches(request.host, str(host)) for host in scope.get("in_scope_hosts", []))
    if not in_scope:
        return VerdictRecord(action="blocked", reason="out_of_scope_host")
    if profile == "scope_only":
        return VerdictRecord(action="forwarded", reason="scope_only_in_scope")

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
                matched = {"id": extra.get("id", "extra_method"), "operation_id": extra.get("id"),
                           "method": method, "path": extra.get("path"), "source": "extra_methods"}
                break

    if _excluded(method, path, matched, data.get("excluded_operations")):
        return VerdictRecord(action="blocked", reason="excluded_operation",
                             allowlist_rule=matched.get("id") if matched else None)

    if matched is None:
        if data.get("undocumented_policy") == "allow_and_flag":
            return VerdictRecord(action="forwarded", reason="undocumented_allow_and_flag", tags=("undocumented",))
        return VerdictRecord(action="blocked", reason="undocumented_operation")

    # The match is reported so the client can fill Event.operation_id and route_template. Nothing else.
    match = {"operation_id": matched.get("operation_id"), "route_template": matched.get("path")}
    return VerdictRecord(action="forwarded", reason="allowlisted_operation",
                         allowlist_rule=matched.get("id"), metadata=match)
