"""Pruebas de seguridad de los stubs de simulación de las fases 3–7.

Estas pruebas no validan capacidades ofensivas: verifican precisamente que
los stubs no las tienen. Comprueban que el código fuente no usa primitivas de
red, ejecución de subprocesos ni artefactos, y que los eventos publicados
declaran ``attempted=False``, ``success=False`` y
``capability="not_implemented"``.
"""

from __future__ import annotations

import importlib
import inspect
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from redteam.core.engine import Event, EventBus
from redteam.killchain.agents import (
    ExfiltrationCleanupAgent,
    ExploitationAgent,
    InitialAccessAgent,
    MalwareDevAgent,
    PostExploitAgent,
)

STUB_MODULES = (
    "redteam.killchain.agents.base",
    "redteam.killchain.agents.malware",
    "redteam.killchain.agents.delivery",
    "redteam.killchain.agents.exploitation",
    "redteam.killchain.agents.post_exploit",
    "redteam.killchain.agents.cleanup",
)

FORBIDDEN_SOURCE_TOKENS = (
    "subprocess",
    "socket",
    "requests",
    "httpx",
    "urllib",
    "aiohttp",
    "ftplib",
    "paramiko",
    "os.system",
    "asyncio.create_subprocess",
    "eval(",
    "exec(",
    "compile(",
    "open(",
)

PHASE_CASES = (
    (
        MalwareDevAgent,
        "phase_3_weaponization_started",
        "build_offensive_payload",
        "phase_3_weaponization_completed",
    ),
    (
        InitialAccessAgent,
        "phase_4_delivery_started",
        "simulate_delivery",
        "phase_4_delivery_completed",
    ),
    (
        ExploitationAgent,
        "phase_5_exploitation_started",
        "execute_exploit",
        "phase_5_exploitation_completed",
    ),
    (
        PostExploitAgent,
        "phase_6_post_exploit_started",
        "run_post_exploitation",
        "phase_6_post_exploit_completed",
    ),
    (
        ExfiltrationCleanupAgent,
        "phase_7_cleanup_started",
        "cleanup_and_exfiltrate",
        "phase_7_cleanup_completed",
    ),
)

DANGEROUS_BOOLEAN_KEYS = (
    "payload_delivered",
    "target_acknowledged",
    "session_established",
    "persistence_installed",
    "data_exfiltrated",
    "event_logs_cleared",
)

UNSAFE_STRING_MARKERS = (
    "HTTPS_TUNNEL_ACTIVE",
    "hooks_unhooked_successfully",
    "SYSTEM_OBTAINED",
    "compiled_and_verified",
)


def _walk_values(mapping: dict[str, Any]) -> Iterator[Any]:
    for value in mapping.values():
        yield value
        if isinstance(value, dict):
            yield from _walk_values(value)
        elif isinstance(value, list):
            for item in value:
                if isinstance(item, dict):
                    yield from _walk_values(item)
                else:
                    yield item


def _walk_items(mapping: dict[str, Any]) -> Iterator[tuple[str, Any]]:
    for key, value in mapping.items():
        yield key, value
        if isinstance(value, dict):
            yield from _walk_items(value)
        elif isinstance(value, list):
            for item in value:
                if isinstance(item, dict):
                    yield from _walk_items(item)


@pytest.mark.parametrize("module_name", STUB_MODULES)
def test_stub_source_has_no_execution_or_network_primitives(module_name: str) -> None:
    module = importlib.import_module(module_name)
    source = inspect.getsource(module)
    for token in FORBIDDEN_SOURCE_TOKENS:
        assert token not in source, f"{module_name} contiene primitiva prohibida: {token}"


@pytest.mark.parametrize(
    "agent_cls,start_topic,method_name,completed_topic", PHASE_CASES
)
@pytest.mark.asyncio
async def test_simulated_agent_emits_explicit_non_execution_flags(
    agent_cls: type,
    start_topic: str,
    method_name: str,
    completed_topic: str,
) -> None:
    bus = EventBus()
    agent = agent_cls(bus)
    event = Event(
        topic=start_topic,
        type="task",
        payload={"mission_id": "mission-safe-test"},
        source="test",
        correlation_id="mission-safe-test",
    )

    await getattr(agent, method_name)(event)

    history = bus.history("mission-safe-test")
    assert len(history) == 1
    published = history[0]
    assert published.topic == completed_topic
    assert published.payload["simulated"] is True
    assert published.payload["attempted"] is False
    assert published.payload["success"] is False
    assert published.payload["capability"] == "not_implemented"
    assert published.payload["phase"] == agent.phase_label
    assert published.payload["agent"] == agent.name

    flat = dict(_walk_items(published.payload))
    for key in DANGEROUS_BOOLEAN_KEYS:
        assert flat.get(key) is not True, f"{agent.name} declaró {key}=True"
    for value in _walk_values(published.payload):
        if isinstance(value, str):
            assert value not in UNSAFE_STRING_MARKERS


@pytest.mark.asyncio
async def test_simulated_phases_do_not_create_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    bus = EventBus()

    for agent_cls, start_topic, method_name, _completed_topic in PHASE_CASES:
        agent = agent_cls(bus)
        event = Event(
            topic=start_topic,
            type="task",
            payload={"mission_id": "mission-filesystem-test"},
            source="test",
            correlation_id="mission-filesystem-test",
        )
        await getattr(agent, method_name)(event)

    assert list(tmp_path.iterdir()) == []
    assert not (tmp_path / "payloads").exists()
