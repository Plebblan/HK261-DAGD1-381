"""Redaction helpers for request and response payloads."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

# A credential key followed by its value, e.g. ``"password": "x"`` or ``token=x``.
_SECRET_ASSIGNMENT = re.compile(
    r"""(?i)(["']?(?:authorization|proxy-authorization|cookie|set-cookie|password|passwd|secret|token|access[_-]?token|refresh[_-]?token|api[_-]?key)["']?\s*[:=]\s*)(?:"(?:\\.|[^"])*"|'(?:\\.|[^'])*'|[^\s,;}\]]+)"""
)
# The value of an Authorization or Proxy-Authorization header.
_AUTH_HEADER = re.compile(
    r"(?i)((?:proxy-)?authorization\s*[:=]\s*)(?:bearer\s+)?[^\s,;]+"
)
# The whole value of a Cookie or Set-Cookie header line.
_COOKIE_HEADER = re.compile(r"(?im)((?:cookie|set-cookie)\s*[:=]\s*)[^\r\n]+")
# A labelled request or response body in log text.
_BODY_FIELD = re.compile(
    r"""(?i)(["']?(?:(?:request|response|raw)[_\s-]?)?(?:body|payload)["']?\s*[:=]\s*)(\{.*|\[.*|"(?:\\.|[^"])*"|'(?:\\.|[^'])*'|[^\s,;]+)"""
)
# A bare JSON Web Token.
_JWT = re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])")
# Mapping keys whose value is always masked.
_SENSITIVE_KEY = re.compile(
    r"(?i)(?:authorization|proxy-authorization|cookie|set-cookie|password|passwd|secret|token|access[_-]?token|refresh[_-]?token|api[_-]?key|client[_-]?secret)"
)


# Known secret values (literal inventory passwords and tokens, resolved env values),
# registered by the inventory loader and the session module. Replaced
# wherever they appear, whatever the key, on top of the key-based rules below.
# Values shorter than _MIN_SECRET_LEN are not registered, so that short common
# strings are not masked across every payload.
_MIN_SECRET_LEN = 4
_KNOWN_SECRETS: set[str] = set()


def register_secret_values(values: Any) -> None:
    """Register secret values to be masked by every redaction call of this process."""
    for value in values:
        if isinstance(value, str) and len(value) >= _MIN_SECRET_LEN:
            _KNOWN_SECRETS.add(value)


def clear_secret_values() -> None:
    """Forget every registered value (end of a run; tests)."""
    _KNOWN_SECRETS.clear()


def _mask_known(text: str) -> str:
    """Replace every registered secret value, longest first, so overlapping values are fully masked."""
    for secret in sorted(_KNOWN_SECRETS, key=len, reverse=True):
        if secret in text:
            text = text.replace(secret, "[REDACTED]")
    return text


def redact_payload(payload: Any) -> Any:
    """Recursively mask credential fields and credential-like text values."""
    if isinstance(payload, Mapping):
        if isinstance(payload.get("name"), str) and _SENSITIVE_KEY.search(payload["name"]):
            return {**{key: redact_payload(value) for key, value in payload.items() if key != "value"}, "value": "[REDACTED]"}
        result = {}
        for key, value in payload.items():
            if isinstance(key, str) and _SENSITIVE_KEY.search(key):
                result[key] = "[REDACTED]"
            elif isinstance(key, str) and key.lower() in {"cookies", "cookie_jar"} and isinstance(value, list):
                result[key] = [
                    {**{name: redact_payload(item) for name, item in cookie.items() if name != "value"}, "value": "[REDACTED]"}
                    if isinstance(cookie, Mapping) and "value" in cookie else redact_payload(cookie)
                    for cookie in value
                ]
            else:
                result[key] = redact_payload(value)
        return result
    if isinstance(payload, (list, tuple)):
        return [redact_payload(value) for value in payload]
    if isinstance(payload, bytes):
        payload = payload.decode("utf-8", "replace")
    if isinstance(payload, str):
        return redact_log_text(payload)
    return payload


def redact_log_text(text: str) -> str:
    """Redact known secret values, common credentials and labeled bodies from a log message."""
    text = _mask_known(text)
    text = _AUTH_HEADER.sub(r"\1[REDACTED]", text)
    text = _COOKIE_HEADER.sub(r"\1[REDACTED]", text)
    text = _SECRET_ASSIGNMENT.sub(r"\1[REDACTED]", text)
    text = _BODY_FIELD.sub(r"\1[REDACTED]", text)
    return _JWT.sub("[REDACTED]", text)
