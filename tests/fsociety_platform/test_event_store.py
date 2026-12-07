from __future__ import annotations

from datetime import datetime, timezone

import pytest

from fsociety.infrastructure.persistence.event_store import EventEnvelope, EventStore


def event(index: int, *, correlation_id: str = "corr-1", event_type: str = "test.event") -> EventEnvelope:
    return EventEnvelope(
        event_id=f"evt-{index}",
        correlation_id=correlation_id,
        engagement_id="engagement-1",
        event_type=event_type,
        source="pytest",
        payload={"index": index, "data": "á"},
        timestamp_utc=datetime(2026, 1, 1, tzinfo=timezone.utc),
        execution_context={"principal": "tester"},
    )


def test_append_is_idempotent_and_ordered(tmp_path) -> None:
    store = EventStore(tmp_path / "events.db")
    first = store.append(event(1))
    duplicate = store.append(event(1))
    second = store.append(event(2))
    assert first.inserted is True
    assert duplicate.inserted is False
    assert duplicate.global_seq == first.global_seq
    assert second.global_seq > first.global_seq
    assert store.count() == 2
    assert [item.payload["index"] for item in store.read()] == [1, 2]
    assert store.verify_chain()


def test_replay_by_correlation_and_mission(tmp_path) -> None:
    store = EventStore(tmp_path / "events.db")
    first = event(1)
    store.append(first)
    store.append(event(2))
    other = EventEnvelope(
        event_id="evt-other",
        correlation_id="corr-2",
        engagement_id="engagement-1",
        event_type="other.event",
        source="pytest",
        payload={},
    )
    store.append(other)
    replayed = list(store.replay(correlation_id="corr-1"))
    assert len(replayed) == 2
    assert store.get("evt-other") is not None


def test_chain_detects_tampering(tmp_path) -> None:
    store = EventStore(tmp_path / "events.db")
    store.append(event(1))
    store.append(event(2))
    store.db.execute("UPDATE events SET payload_json = '{\"index\":99}' WHERE event_id = 'evt-1'")
    assert store.verify_chain() is False


def test_delivery_bookkeeping_and_dead_letters(tmp_path) -> None:
    store = EventStore(tmp_path / "events.db")
    envelope = event(1)
    store.append(envelope)
    assert not store.is_delivered("sub-1", envelope.event_id)
    store.mark_delivery("sub-1", envelope.event_id, status="delivered", attempts=1)
    assert store.is_delivered("sub-1", envelope.event_id)
    assert store.get_checkpoint("sub-1") == 0
    store.checkpoint("sub-1", 1)
    assert store.get_checkpoint("sub-1") == 1

    second = event(2)
    store.append(second)
    store.dead_letter(
        subscription_id="sub-1", envelope=second, attempts=3, error="boom"
    )
    assert store.is_delivered("sub-1", second.event_id)
    dead_letters = store.list_dead_letters()
    assert len(dead_letters) == 1
    assert dead_letters[0]["error"] == "boom"
    assert dead_letters[0]["payload"]["event_id"] == second.event_id


def test_invalid_envelope_is_rejected() -> None:
    with pytest.raises(Exception):
        EventEnvelope(
            event_id="",
            correlation_id="corr",
            engagement_id="engagement",
            event_type="type",
            source="source",
            payload={},
        )
