"""Runtime egress guard (DR18, in-depth §5.4)."""

import asyncio
import socket
import subprocess
import threading

import pytest

from src.client import egress_guard
from src.client.egress_guard import EgressViolation

from test_gateway_client import make_client, step


@pytest.fixture
def guard():
    reasons = []
    egress_guard.activate(on_violation=reasons.append)
    try:
        yield reasons
    finally:
        egress_guard.deactivate()


def _connect(port):
    with socket.create_connection(("127.0.0.1", port), timeout=1):
        pass


def test_direct_connection_outside_admission_is_denied(target, guard):
    with pytest.raises(EgressViolation):
        _connect(target.port)
    assert target.requests == [] and guard and egress_guard.violations() == 1


def test_client_path_passes(target, evidence, guard):
    _, writer = evidence
    client, _ = make_client(target, writer)
    assert asyncio.run(client.request("GET", "/items", step=step())).status == 200
    assert not guard


def test_admission_for_one_port_does_not_cover_another(target, guard):
    other = socket.socket()
    other.bind(("127.0.0.1", 0))
    other.listen(1)
    try:
        with egress_guard.admitted("127.0.0.1", target.port):
            _connect(target.port)
            with pytest.raises(EgressViolation):
                _connect(other.getsockname()[1])
    finally:
        other.close()


def test_raw_thread_without_admission_is_denied(target, guard):
    errors = []

    def worker():
        try:
            _connect(target.port)
        except EgressViolation as exc:
            errors.append(exc)

    with egress_guard.admitted("127.0.0.1", target.port):
        thread = threading.Thread(target=worker)  # a plain thread does not inherit the admission
        thread.start()
        thread.join()
    assert len(errors) == 1


def test_subprocess_denied_unless_allowed(guard):
    with pytest.raises(EgressViolation):
        subprocess.run(["curl", "--version"], capture_output=True)
    egress_guard.activate(allowed_executables=["true"])
    subprocess.run(["true"], check=True)
    with pytest.raises(EgressViolation):
        subprocess.run(["/usr/bin/env", "true"])


def test_allowed_executables_are_bare_names():
    with pytest.raises(ValueError):
        egress_guard.activate(allowed_executables=["/usr/bin/curl"])
    egress_guard.deactivate()


def test_inactive_guard_enforces_nothing(target):
    egress_guard.install()
    assert not egress_guard.is_active()
    _connect(target.port)
