import asyncio

import pytest

from src.store.writer import StoreWriter


class _BatchFailingStore:
    def __init__(self, *, failed_event_id=None):
        self.failed_event_id = failed_event_id
        self.calls = []
        self.inserted = []

    def append_events(self, events):
        self.calls.append([event["event_id"] for event in events])
        if len(events) > 1:
            raise ValueError("batch validation failed")
        event_id = events[0]["event_id"]
        if event_id == self.failed_event_id:
            raise ValueError("invalid record")
        self.inserted.append(event_id)
        return 1

    def append_responses(self, responses):
        raise AssertionError("response path was not expected")


def test_failed_batch_records_are_retried_and_good_records_commit():
    store = _BatchFailingStore()
    writer = StoreWriter(store, batch_max_events=2, batch_max_ms=30)

    async def submit_batch():
        return await asyncio.gather(
            writer.write_event({"event_id": "event-1", "run_id": "run-1"}),
            writer.write_event({"event_id": "event-2", "run_id": "run-1"}),
        )

    try:
        asyncio.run(submit_batch())
        assert store.inserted == ["event-1", "event-2"]
        assert store.calls[0] == ["event-1", "event-2"]
        assert store.calls[1:] == [["event-1"], ["event-2"]]
        assert writer.health().last_error is None
    finally:
        writer.close()


def test_persistent_record_failure_reaches_caller_and_stays_in_health():
    store = _BatchFailingStore(failed_event_id="event-bad")
    writer = StoreWriter(store, batch_max_events=2, batch_max_ms=30)

    async def submit_batch():
        return await asyncio.gather(
            writer.write_event({"event_id": "event-good", "run_id": "run-1"}),
            writer.write_event({"event_id": "event-bad", "run_id": "run-1"}),
            return_exceptions=True,
        )

    try:
        results = asyncio.run(submit_batch())
        assert results[0] is None
        assert isinstance(results[1], ValueError)
        assert store.inserted == ["event-good"]
        health = writer.health()
        assert health.state == "healthy"
        assert "event-bad" in health.last_error
        assert "invalid record" in health.last_error

        # A later successful write does not hide the earlier failed record.
        store.failed_event_id = None
        asyncio.run(writer.write_event({"event_id": "event-later", "run_id": "run-1"}))
        assert writer.health().last_error == health.last_error
    finally:
        writer.close()
