"""Enumeración pasiva de subdominios vía Certificate Transparency (crt.sh).

Técnica 100% pasiva y pública: no se envía ningún tráfico al target, solo
se consulta el log público de certificados emitidos. No hay rotación de
fingerprint TLS/JA3 ni evasión de anti-bot: es una llamada HTTP normal a
una API pública documentada.
"""

from __future__ import annotations

import json
import logging
from typing import Any

import httpx

from redteam.core.guardrails import ScopePolicy, enforce_scope

logger = logging.getLogger("redteam.osint.subdomain_enum")

CRT_SH_URL = "https://crt.sh/"


async def subdomain_enum(*, target: str, timeout: float = 15.0) -> dict[str, Any]:
    """Consulta crt.sh y devuelve los subdominios únicos vistos para `target`.

    Nota: esta función en sí no valida alcance; úsala siempre envuelta con
    `with_scope(policy)` (ver abajo) para exigir que `target` esté
    autorizado antes de hacer la petición de red.
    """
    params = {"q": f"%.{target}", "output": "json"}
    async with httpx.AsyncClient(timeout=timeout) as client:
        resp = await client.get(CRT_SH_URL, params=params)
        resp.raise_for_status()
        try:
            rows = resp.json()
        except json.JSONDecodeError:
            rows = []

    subdomains: set[str] = set()
    for row in rows:
        name_value = row.get("name_value", "")
        for name in name_value.split("\n"):
            name = name.strip().lstrip("*.")
            if name == target or name.endswith("." + target):
                subdomains.add(name)

    return {
        "target": target,
        "subdomains": sorted(subdomains),
        "source": "crt.sh",
    }


def with_scope(policy: ScopePolicy):
    """Devuelve `subdomain_enum` envuelta con la comprobación de alcance de `policy`."""
    return enforce_scope(policy)(subdomain_enum)
