"""Pure normalizer contract tests."""

from __future__ import annotations

import hashlib

import pytest

from src.gateway.engine import canonical_path
from src.proxy.normalizer import (
    NormalizationError,
    canonicalize_host,
    canonicalize_path,
    normalize_request,
)


@pytest.mark.parametrize(
    ("host", "scheme", "expected"),
    [
        ("EXAMPLE.COM", "https", "example.com"),
        ("Example.com:443", "https", "example.com"),
        ("Example.com:80", "http", "example.com"),
        ("Example.com:8080", "https", "example.com:8080"),
        ("[::1]:443", "https", "[::1]"),
    ],
)
def test_accepted_hosts(host: str, scheme: str, expected: str) -> None:
    assert canonicalize_host(host, scheme) == expected


@pytest.mark.parametrize(
    "host",
    [
        "",
        "user@example.com",
        "example.com:bad",
        "example.com:70000",
        "example.com/path",
        "example.com#fragment",
        "bad host",
        "example.com\\evil",
    ],
)
def test_rejected_hosts(host: str) -> None:
    with pytest.raises(NormalizationError, match="non_canonical"):
        canonicalize_host(host, "https")


@pytest.mark.parametrize(
    "path",
    [
        "/.",
        "/..",
        "/a/./b",
        "/a/../b",
        "/%2e",
        "/%2E/",
        "/%2e%2e/",
        "/%2f",
        "/%5c",
        "/%00",
        "/%252e",
        "/%252f",
        "/a\\b",
        "/a#b",
        "//evil",
        "/a\nb",
        "/a\x7f",
    ],
)
def test_rejected_paths(path: str) -> None:
    with pytest.raises(NormalizationError, match="non_canonical"):
        canonicalize_path(path)


@pytest.mark.parametrize("path", ["/", "/users", "/a%20b", "/caf%C3%A9"])
def test_accepted_paths(path: str) -> None:
    assert canonicalize_path(path).startswith("/")


def test_engine_normalizer_path_parity() -> None:
    bad_paths = [
        "/.",
        "/..",
        "/%2e",
        "/%2E/",
        "/%2f",
        "/%5c",
        "/%00",
        "/%252e",
        "//evil",
        "/a\\b",
        "/a#b",
        "/a\nb",
        "/a\x7f",
    ]
    for path in bad_paths:
        with pytest.raises(ValueError):
            canonical_path(path)
        with pytest.raises(NormalizationError):
            canonicalize_path(path)


def test_header_handling_and_lab_headers_ignored() -> None:
    clean = normalize_request(
        method="get",
        scheme="HTTPS",
        host="Example.COM",
        path="/users",
        headers={"Accept": "application/json", "X-Lab-Case": "one"},
    )
    spoofed = normalize_request(
        method="GET",
        scheme="https",
        host="example.com",
        path="/users",
        headers={
            "accept": "application/json",
            "x-lab-case": "two",
            "x-runtrace-actor": "attacker",
            "x-range-approval": "true",
        },
    )
    assert clean.gateway_request.headers == {"accept": "application/json"}
    assert spoofed.gateway_request.headers == {"accept": "application/json"}
    assert clean.request_fingerprint == spoofed.request_fingerprint


@pytest.mark.parametrize(
    ("headers"),
    [
        {"Content-Length": "10", "content-length": "20"},
        {"Content-Length": "10", "Transfer-Encoding": "chunked"},
    ],
)
def test_conflicting_or_ambiguous_content_length(headers: dict[str, str]) -> None:
    with pytest.raises(NormalizationError, match="non_canonical"):
        normalize_request(
            method="POST",
            scheme="https",
            host="example.com",
            path="/submit",
            headers=headers,
        )


def test_hash_before_redact_password_and_jwt() -> None:
    body = b'{"password":"secret","token":"eyJ.payload.signature"}'
    result = normalize_request(
        method="POST",
        scheme="https",
        host="example.com",
        path="/login",
        body=body,
    )
    assert result.raw_body_hash == hashlib.sha256(body).hexdigest()


def test_fingerprint_stable_and_changes_for_each_field() -> None:
    base = normalize_request(
        method="post",
        scheme="https",
        host="Example.com",
        path="/login",
        query="b=2&a=1",
        body=b"body",
    )
    reordered = normalize_request(
        method="POST",
        scheme="https",
        host="example.com",
        path="/login",
        query="a=1&b=2",
        body=b"body",
    )
    assert base.request_fingerprint == reordered.request_fingerprint

    variants = [
        normalize_request(method="GET", scheme="https", host="example.com", path="/login", query="b=2&a=1", body=b"body"),
        normalize_request(method="POST", scheme="https", host="other.example", path="/login", query="b=2&a=1", body=b"body"),
        normalize_request(method="POST", scheme="https", host="example.com", path="/other", query="b=2&a=1", body=b"body"),
        normalize_request(method="POST", scheme="https", host="example.com", path="/login", query="b=3&a=1", body=b"body"),
        normalize_request(method="POST", scheme="https", host="example.com", path="/login", query="b=2&a=1", body=b"changed"),
    ]
    for variant in variants:
        assert variant.request_fingerprint != base.request_fingerprint
