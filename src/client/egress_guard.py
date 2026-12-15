"""Runtime egress guard (DR18, in-depth §5.4): one outbound path, enforced at runtime.

A process-wide audit hook ([S] PEP 578, ``sys.addaudithook``) denies every
socket connection and every subprocess unless:
- the connection happens inside an admission opened by ``GatewayClient`` for
  that host and port (``admitted``), or
- the executable is listed in ``isolation.allowed_executables`` (Q-31; empty by
  default, filled only by the crawl stage).

An audit hook cannot be removed once added, so the hook is installed once per
process and enforces only between ``activate()`` and ``deactivate()``, which
the runner calls around the stages. In-process only: native code or another
process can bypass it (it guards against bugs and stray imports).
"""

from __future__ import annotations

import contextvars
import os
import socket
import sys
import threading
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Callable, Iterable, Iterator


class EgressViolation(RuntimeError):
    """Egress outside an admitted client request; aborts the run (fail closed)."""


@dataclass(frozen=True)
class _Admission:
    host: str
    port: int
    addresses: frozenset[str]


_admission: contextvars.ContextVar[_Admission | None] = contextvars.ContextVar("egress_admission", default=None)
_lock = threading.Lock()
_installed = False
_active = False
_allowed_executables: frozenset[str] = frozenset()
_on_violation: Callable[[str], None] | None = None
_violations = 0

_SUBPROCESS_EVENTS = {"subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.spawn", "os.fork", "os.forkpty", "pty.spawn"}


def install() -> None:
    """Add the audit hook once per process (inactive until ``activate``)."""
    global _installed
    with _lock:
        if not _installed:
            sys.addaudithook(_hook)
            _installed = True


def activate(*, allowed_executables: Iterable[str] = (), on_violation: Callable[[str], None] | None = None) -> None:
    """Start enforcing; ``on_violation`` receives the reason (the runner pushes ``stop(egress_violation)``)."""
    global _active, _allowed_executables, _on_violation, _violations
    install()
    names = frozenset(str(name) for name in allowed_executables)
    if any(not name or os.sep in name for name in names):
        raise ValueError("allowed_executables lists bare executable names")
    with _lock:
        _allowed_executables, _on_violation, _violations, _active = names, on_violation, 0, True


def deactivate() -> None:
    global _active, _on_violation
    with _lock:
        _active, _on_violation = False, None


def is_active() -> bool:
    return _active


def violations() -> int:
    return _violations


@contextmanager
def admitted(host: str, port: int) -> Iterator[None]:
    """Allow connections to ``host:port`` (and its resolved addresses) in this context only."""
    addresses = {host}
    try:
        for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM):
            addresses.add(str(info[4][0]))
    except OSError:
        pass  # the connect itself will fail; nothing extra is admitted
    token = _admission.set(_Admission(host, int(port), frozenset(addresses)))
    try:
        yield
    finally:
        _admission.reset(token)


def _violation(reason: str) -> None:
    global _violations
    _violations += 1
    sink = _on_violation
    if sink is not None:
        try:
            sink(reason)
        except Exception:  # the raise below is what stops the egress
            pass
    raise EgressViolation(reason)


def _hook(event: str, args: tuple) -> None:
    if not _active:
        return
    if event == "socket.connect":
        address = args[1] if len(args) > 1 else None
        admission = _admission.get()
        if admission is None:
            _violation(f"socket.connect to {address!r} outside an admitted request")
        if not (isinstance(address, tuple) and len(address) >= 2
                and str(address[0]) in admission.addresses and int(address[1]) == admission.port):
            _violation(f"socket.connect to {address!r} does not match admission {admission.host}:{admission.port}")
    elif event in _SUBPROCESS_EVENTS:
        executable = _executable(event, args)
        if executable is None or os.path.basename(executable) not in _allowed_executables:
            _violation(f"{event} of {executable!r} is not in isolation.allowed_executables")


def _executable(event: str, args: tuple) -> str | None:
    if not args:
        return None
    first = args[0]
    if event == "subprocess.Popen":
        executable, argv = args[0], args[1] if len(args) > 1 else None
        if executable:
            return os.fsdecode(executable)
        if isinstance(argv, (list, tuple)) and argv:
            return os.fsdecode(argv[0])
        if isinstance(argv, (str, bytes)):
            return os.fsdecode(argv).split()[0] if os.fsdecode(argv).split() else None
        return None
    if event == "os.system":
        text = os.fsdecode(first)
        return text.split()[0] if text.split() else None
    return os.fsdecode(first) if isinstance(first, (str, bytes, os.PathLike)) else None
