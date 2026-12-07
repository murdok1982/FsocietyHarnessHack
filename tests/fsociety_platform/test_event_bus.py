from __future__ import annotations

import asyncio

import pytest

from fsociety.infrastructure.persistence.event_store import EventEnvelope, EventStore
from fsociety.orchestration.events.bus import DurableEventBus, topic_matches


def envelope(index: int, *, event_type: str = "demo.event") -> EventEnvelope:
    return EventEnvelope(
        event_id=f"evt-{index}",
        correlation_id="corr-1",
        engagement_id="engagement-1",
        event_type=event_type,
        source="pytest",
        payload={"index": index},
    )


def test_topic_matching() -> None:
    assert topic_matches("*", "anything")
    assert topic_matches("demo.*", "demo.event")
    assert topic_matches("demo.*", "demo")
    assert not topic_matches("demo.*", "other.event")


@pytest.mark.asyncio
async def test_bus_delivers_once_and_deduplicates(tmp_path) -> None:
    store = EventStore(tmp_path / "events.db")
    bus = DurableEventBus(store, retry_base_seconds=0.001)
    received: list[str] = []

    async def handler(item: EventEnvelope) -> None:
        received.append(item.event_id)

    bus.subscribe("demo.*", handler, subscriber_id="consumer-1")
    await bus.start()
    try:
        await bus.publish(envelope(1))
        await bus.publish(envelope(1))
        await bus.publish(envelope(2))
        await asyncio.sleep(0.1)
    finally:
        await bus.stop()
    assert received == ["evt-1", "evt-2"]
    assert bus.stats.published == 2
    assert bus.stats.duplicate_publishes == 1


@pytest.mark.asyncio
async def test_failed_handler_retries_then_dead_letters(tmp_path) -> None:
    store = EventStore(tmp_path / "events.db")
    bus = DurableEventBus(store, max_attempts=2, retry_base_seconds=0.001)
    calls = 0

    async def handler(_item: EventEnvelope) -> None:
        nonlocal calls
        calls += 1
        raise RuntimeError("handler exploded")

    bus.subscribe("demo.*", handler, subscriber_id="consumer-1")
    await bus.start()
    try:
        await bus.publish(envelope(1))
        await asyncio.sleep(0.1)
    finally:
        await bus.stop()
    assert calls == 2
    assert bus.stats.dead_lettered == 1
    assert len(store.list_dead_letters()) == 1


@pytest.mark.asyncio
async def test_recovery_delivers_persisted_events(tmp_path) -> None:
    path = tmp_path / "events.db"
    store = EventStore(path)
    store.append(envelope(1))
    fresh_store = EventStore(path)
    bus = DurableEventBus(fresh_store, retry_base_seconds=0.001)
    received: list[str] = []

    async def handler(item: EventEnvelope) -> None:
        received.append(item.event_id)

    bus.subscribe("demo.*", handler, subscriber_id="consumer-recovery")
    await bus.start()
    try:
        await asyncio.sleep(0.1)
    finally:
        await bus.stop()
    assert received == ["evt-1"]


@pytest.mark.asyncio
async def test_graceful_shutdown_leaves_no_duplicate_delivery(tmp_path) -> None:
    store = EventStore(tmp_path / "events.db")
    bus = DurableEventBus(store, retry_base_seconds=0.001)
    received: list[str] = []

    async def handler(item: EventEnvelope) -> None:
        await asyncio.sleep(0.01)
        received.append(item.event_id)

    bus.subscribe("demo.*", handler, subscriber_id="consumer-1")
    await bus.start()
    for index in range(5):
        await bus.publish(envelope(index))
    await bus.stop()

    second = DurableEventBus(store, retry_base_seconds=0.001)
    second_received: list[str] = []

    async def second_handler(item: EventEnvelope) -> None:
        second_received.append(item.event_id)

    second.subscribe("demo.*", second_handler, subscriber_id="consumer-1")
    await second.start()
    await asyncio.sleep(0.1)
    await second.stop()
    assert sorted(received) == [f"evt-{index}" for index in range(5)]
    assert second_received == []
