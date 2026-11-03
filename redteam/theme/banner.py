"""Secuencia de arranque de la consola: silueta encapuchada ASCII + glitch-reveal.

La silueta es una figura abstracta y genérica (encapuchado, cara en sombra)
del imaginario "hacker terminal" — no reproduce la máscara de ninguna serie
ni la cara de ningún actor o personaje real. El objetivo es la atmósfera,
no la réplica de un asset con copyright.
"""

from __future__ import annotations

import asyncio

from redteam.theme.effects import (
    BOLD_GREEN,
    GREEN,
    bit_rain,
    glitch_reveal,
    supports_animation,
    typewriter,
)

_HOODED_FIGURE = r"""
              .-'''''-.
            .'         '.
           /   .-----.   \
          |   /  ...  \   |
          |  | ::::::: |  |
          |   \  ...  /   |
           \   '-----'   /
            '.         .'
         _.-'|  _____  |'-._
        /    | |     | |    \
       /     | |  O  | |     \
      /______|_|_____|_|______\
"""

_TAGLINES = (
    "ningun sistema es perfecto. todos tienen una grieta.",
    "la informacion solo existe donde alguien no la protegio.",
    "no hackeas un sistema. hackeas la confianza en el.",
)


async def boot_sequence(subtitle: str = "fsociety // harnesshack — suite de reconocimiento autorizado") -> None:
    """Imprime la animación de arranque. No-op silencioso si no hay tty."""
    if not supports_animation():
        print("FSOCIETY//HARNESSHACK :: " + subtitle)
        return

    print(f"{GREEN}{_HOODED_FIGURE}{'':<0}\033[0m")
    await bit_rain(lines=4)
    await glitch_reveal("F S O C I E T Y", frames=6, color=BOLD_GREEN)
    await asyncio.sleep(0.12)
    await glitch_reveal("H A R N E S S H A C K", frames=4, color=BOLD_GREEN)
    await asyncio.sleep(0.15)
    await typewriter(f"   {subtitle}", color=GREEN, delay=0.012)
    import random

    await typewriter(f"   > {random.choice(_TAGLINES)}", color=GREEN, delay=0.012)
    print()
