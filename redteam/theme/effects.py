"""Efectos de terminal ANSI: typewriter, glitch-reveal, spinner, lluvia de bits.

Todas las funciones son `async def` para integrarse sin bloquear en el
loop de asyncio del motor. Cada una comprueba `supports_animation()` y,
si la salida no es una tty (pipe, CI, test), degrada a un `print` plano
en una sola línea — así nunca se ensucian logs ni se rompen tests.
"""

from __future__ import annotations

import asyncio
import os
import random
import sys

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
GREEN = "\033[92m"
BOLD_GREEN = "\033[1;92m"
CYAN = "\033[96m"
YELLOW = "\033[93m"
MAGENTA = "\033[95m"
RED = "\033[91m"

_CLEAR_LINE = "\033[2K\r"
_GLITCH_CHARS = "!<>-_\\/[]{}=+*^?#01"


def supports_animation() -> bool:
    """False si la salida no es interactiva o si REDTEAM_NO_ANIMATION está activo."""
    if os.environ.get("REDTEAM_NO_ANIMATION"):
        return False
    try:
        return sys.stdout.isatty()
    except Exception:  # noqa: BLE001
        return False


async def typewriter(text: str, *, delay: float = 0.018, color: str = GREEN) -> None:
    """Escribe `text` carácter a carácter, como si se tecleara en vivo."""
    if not supports_animation():
        print(text)
        return
    for ch in text:
        sys.stdout.write(f"{color}{ch}{RESET}")
        sys.stdout.flush()
        await asyncio.sleep(delay)
    sys.stdout.write("\n")
    sys.stdout.flush()


async def glitch_reveal(text: str, *, frames: int = 5, delay: float = 0.03, color: str = BOLD_GREEN) -> None:
    """Revela `text` a través de unos frames de caracteres "corrompidos" antes de asentar."""
    if not supports_animation():
        print(text)
        return
    for _ in range(frames):
        scrambled = "".join(
            ch if ch == " " or random.random() < 0.55 else random.choice(_GLITCH_CHARS)
            for ch in text
        )
        sys.stdout.write(_CLEAR_LINE + color + scrambled + RESET)
        sys.stdout.flush()
        await asyncio.sleep(delay)
    sys.stdout.write(_CLEAR_LINE + color + text + RESET + "\n")
    sys.stdout.flush()


async def spinner(label: str, *, duration: float = 0.9, color: str = GREEN, ok_tag: str = "OK") -> None:
    """Spinner breve con `label`, termina marcando [OK] en la misma línea."""
    if not supports_animation():
        print(label)
        return
    frames = ["|", "/", "-", "\\"]
    elapsed = 0.0
    i = 0
    step = 0.08
    while elapsed < duration:
        sys.stdout.write(f"{_CLEAR_LINE}{color}[{frames[i % len(frames)]}] {label}{RESET}")
        sys.stdout.flush()
        await asyncio.sleep(step)
        elapsed += step
        i += 1
    sys.stdout.write(f"{_CLEAR_LINE}{color}[{ok_tag}] {label}{RESET}\n")
    sys.stdout.flush()


async def bit_rain(*, width: int = 56, lines: int = 5, delay: float = 0.04, color: str = DIM + GREEN) -> None:
    """Ráfaga corta de "lluvia de bits" decorativa (0/1 aleatorios)."""
    if not supports_animation():
        return
    for _ in range(lines):
        line = "".join(random.choice("01") for _ in range(width))
        print(f"{color}{line}{RESET}")
        await asyncio.sleep(delay)
