from __future__ import annotations

import asyncio

import pytest

from redteam.core.engine import Event, EventBus, Orchestrator
from redteam.theme.effects import glitch_reveal, spinner, supports_animation, typewriter
from redteam.theme.presenter import TerminalPresenter


def test_supports_animation_is_false_when_env_flag_set(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("REDTEAM_NO_ANIMATION", "1")
    assert supports_animation() is False


@pytest.mark.asyncio
async def test_effects_degrade_to_plain_print_without_tty(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("REDTEAM_NO_ANIMATION", "1")
    await typewriter("hola")
    await glitch_reveal("mundo")
    await spinner("tarea")
    out = capsys.readouterr().out
    assert "hola" in out
    assert "mundo" in out
    assert "tarea" in out
    # sin tty no debe haber códigos de escape ANSI
    assert "\033[" not in out


@pytest.mark.asyncio
async def test_presenter_disabled_is_pure_noop(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("REDTEAM_NO_ANIMATION", "1")
    bus = EventBus()
    presenter = TerminalPresenter(bus)
    assert presenter.enabled is False
    # no debe lanzar ni bloquear aunque reciba eventos de cualquier tipo
    await presenter.on_event(Event(topic="osint.subdomain.found", type="result", payload={}, source="x"))
    await presenter.on_event(Event(topic="vuln.scan.completed", type="error", payload={}, source="x"))


@pytest.mark.asyncio
async def test_presenter_does_not_block_mission_when_registered(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """El presenter es puramente observador: una misión debe completarse igual con o sin él."""
    monkeypatch.setenv("REDTEAM_NO_ANIMATION", "1")
    orchestrator = Orchestrator()
    presenter = TerminalPresenter(orchestrator.bus)
    orchestrator.register(presenter)

    received: list[Event] = []

    async def collector(event: Event) -> None:
        received.append(event)

    orchestrator.bus.subscribe("collector", "demo.done", collector)

    async with orchestrator:
        await orchestrator.bus.publish(
            Event(topic="demo.done", type="result", payload={"ok": True}, source="t")
        )
        await asyncio.sleep(0.05)

    assert len(received) == 1
