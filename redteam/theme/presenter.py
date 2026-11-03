"""TerminalPresenter: capa de animación conectada al EventBus por fase.

Se suscribe a TODOS los topics ("*") y colorea/anima según el prefijo de
fase (osint/vuln/report/meta) y el tipo de evento (task/result/error).
Es solo un observador: nunca modifica el payload ni bloquea a otros
suscriptores (cada suscripción tiene su propia cola en EventBus), así que
añadirlo o quitarlo no cambia el resultado de ninguna misión real.

Se desactiva automáticamente si la salida no es una tty o si está definida
la variable de entorno REDTEAM_NO_ANIMATION=1 (recomendado en CI/logs).
"""

from __future__ import annotations

from redteam.core.engine import Agent, Event
from redteam.theme.effects import (
    CYAN,
    GREEN,
    MAGENTA,
    RED,
    YELLOW,
    glitch_reveal,
    spinner,
    supports_animation,
)

_PHASE_COLOR = {
    "osint": CYAN,
    "vuln": YELLOW,
    "report": MAGENTA,
    "meta": GREEN,
}
_PHASE_LABEL = {
    "osint": "OSINT",
    "vuln": "VULN-SCAN",
    "report": "REPORT",
    "meta": "META-AGENT",
}


class TerminalPresenter(Agent):
    """Agente de presentación: traduce eventos del bus en animaciones ANSI."""

    name = "terminal_presenter"
    subscriptions = (("*", "on_event"),)

    def __init__(self, bus, *, enabled: bool | None = None) -> None:
        super().__init__(bus)
        self.enabled = supports_animation() if enabled is None else enabled

    def _phase(self, topic: str) -> tuple[str, str]:
        prefix = topic.split(".", 1)[0]
        return _PHASE_LABEL.get(prefix, prefix.upper()), _PHASE_COLOR.get(prefix, GREEN)

    async def on_event(self, event: Event) -> None:
        if not self.enabled or event.source == self.name:
            return

        label, color = self._phase(event.topic)

        if event.type == "task":
            await spinner(f"{label} :: {event.topic}", duration=0.5, color=color)
        elif event.type == "result":
            await glitch_reveal(f"[{label}] {event.topic} -> completado", frames=3, color=color)
        elif event.type == "error":
            await glitch_reveal(f"[{label}] {event.topic} -> FALLO", frames=4, color=RED)
        elif event.type == "feedback":
            await glitch_reveal(f"[{label}] ajuste meta: {event.payload}", frames=2, color=color)
