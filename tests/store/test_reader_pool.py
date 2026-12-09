import threading
import time

import pytest

from src.store.store import Store


def test_reader_pool_waits_for_released_connection(tmp_path):
    store = Store(tmp_path / "reader.db", read_pool_size=1)
    store.create_run(run_id="reader-run")
    store.append_event(event_id="reader-event", run_id="reader-run")
    events = store.get_events(run_id="reader-run")
    next(events)  # Keep the sole pooled connection leased by the generator.
    result = []
    worker = threading.Thread(target=lambda: result.append(store.list_findings(run_id="reader-run")))
    worker.start()
    time.sleep(0.05)
    assert worker.is_alive()
    events.close()
    worker.join(timeout=2)
    try:
        assert not worker.is_alive()
        assert result == [[]]
    finally:
        store.close()


def test_reader_pool_timeout_and_close_wake_waiter(tmp_path):
    store = Store(tmp_path / "reader.db", read_pool_size=1)
    leased = store._get_read_connection()
    outcome = []

    def wait_for_reader():
        try:
            store._get_read_connection(timeout=0.05)
        except BaseException as exc:
            outcome.append(exc)

    waiter = threading.Thread(target=wait_for_reader)
    waiter.start()
    waiter.join(timeout=1)
    assert len(outcome) == 1 and isinstance(outcome[0], TimeoutError)

    store._readers.put(leased)
    with store._reader_lock:
        store._reader_lock.notify_all()
    leased = store._get_read_connection()
    outcome.clear()
    waiter = threading.Thread(target=lambda: _capture_closed(store, outcome))
    waiter.start()
    time.sleep(0.05)
    store.close()
    waiter.join(timeout=1)
    assert len(outcome) == 1 and isinstance(outcome[0], RuntimeError)
    leased.close()


def _capture_closed(store, outcome):
    try:
        store._get_read_connection()
    except BaseException as exc:
        outcome.append(exc)
