"""Meta-agente de auto-mejora: observa el resultado de cada misión y ajusta
parámetros simples de los demás agentes (reintentos, backoff) en función
de éxitos/fallos, guardando el aprendizaje en `MemoryManager`.

No reescribe prompts de "ataque" ni ajusta técnicas ofensivas: su alcance
aquí es puramente operativo (p.ej. "este scrape falló 3 veces por timeout,
sube el backoff") sobre los agentes legítimos (OSINT pasivo, vuln scan
autorizado, reporting).
"""

from __future__ import annotations

import logging
from dataclasses import dataclass

from redteam.core.engine import Agent, Event
from redteam.core.memory_manager import MemoryManager

logger = logging.getLogger("redteam.meta_agent")


@dataclass(slots=True)
class _SkillStats:
    successes: int = 0
    failures: int = 0
    backoff_seconds: float = 1.0

    def failure_rate(self) -> float:
        total = self.successes + self.failures
        return 0.0 if total == 0 else self.failures / total


class MetaOptimizerAgent(Agent):
    """Suscrito a `*.result` y `*.error`; ajusta backoff y registra tácticas."""

    name = "meta_optimizer"
    subscriptions = (
        ("*", "on_event"),
    )

    def __init__(self, bus, memory: MemoryManager | None = None) -> None:
        super().__init__(bus)
        self.memory = memory or MemoryManager()
        self._stats: dict[str, _SkillStats] = {}

    def stats_for(self, skill: str) -> _SkillStats:
        return self._stats.setdefault(skill, _SkillStats())

    async def on_event(self, event: Event) -> None:
        if event.type == "result":
            stats = self.stats_for(event.source)
            stats.successes += 1
            stats.backoff_seconds = max(1.0, stats.backoff_seconds * 0.8)
        elif event.type == "error":
            stats = self.stats_for(event.source)
            stats.failures += 1
            stats.backoff_seconds = min(60.0, stats.backoff_seconds * 2)
            self.memory.remember(
                kind="mission_result",
                text=f"{event.source} falló en topic {event.topic}: {event.payload}",
                metadata={
                    "source": event.source,
                    "topic": event.topic,
                    "correlation_id": event.correlation_id,
                    "failure_rate": stats.failure_rate(),
                    "new_backoff_seconds": stats.backoff_seconds,
                },
            )
            logger.info(
                "meta_agent: %s ajustado a backoff=%.1fs tras fallo (tasa=%.0f%%)",
                event.source,
                stats.backoff_seconds,
                stats.failure_rate() * 100,
            )
            await self.emit(
                "meta.feedback",
                {
                    "target_skill": event.source,
                    "backoff_seconds": stats.backoff_seconds,
                    "failure_rate": stats.failure_rate(),
                },
                correlation_id=event.correlation_id,
            )
