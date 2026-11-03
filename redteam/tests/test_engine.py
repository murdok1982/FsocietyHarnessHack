from __future__ import annotations

import asyncio

import pytest

from redteam.core.engine import Agent, Event, EventBus, Orchestrator


@pytest.mark.asyncio
async def test_publish_delivers_to_matching_subscriber() -> None:
    bus = EventBus()
    received: list[Event] = []

    async def handler(event: Event) -> None:
        received.append(event)

    bus.subscribe("test_sub", "demo.*", handler)
    await bus.start()
    try:
        await bus.publish(Event(topic="demo.hello", type="task", payload={}, source="t"))
        await asyncio.sleep(0.05)
        assert len(received) == 1
        assert received[0].topic == "demo.hello"
    finally:
        await bus.stop()


@pytest.mark.asyncio
async def test_non_matching_topic_is_not_delivered() -> None:
    bus = EventBus()
    received: list[Event] = []

    async def handler(event: Event) -> None:
        received.append(event)

    bus.subscribe("test_sub", "demo.*", handler)
    await bus.start()
    try:
        await bus.publish(Event(topic="other.hello", type="task", payload={}, source="t"))
        await asyncio.sleep(0.05)
        assert received == []
    finally:
        await bus.stop()


class _EchoAgent(Agent):
    name = "echo_agent"
    subscriptions = (("echo.task", "on_task"),)

    async def on_task(self, event: Event) -> None:
        await self.emit("echo.result", {"echo": event.payload}, correlation_id=event.correlation_id)


@pytest.mark.asyncio
async def test_orchestrator_runs_mission_end_to_end() -> None:
    orchestrator = Orchestrator()
    agent = _EchoAgent(orchestrator.bus)
    orchestrator.register(agent)

    results: list[Event] = []

    async def collector(event: Event) -> None:
        results.append(event)

    orchestrator.bus.subscribe("collector", "echo.result", collector)

    async with orchestrator:
        await orchestrator.run_mission("echo.task", {"msg": "hola"})
        await asyncio.sleep(0.05)

    assert len(results) == 1
    assert results[0].payload == {"echo": {"msg": "hola"}}
