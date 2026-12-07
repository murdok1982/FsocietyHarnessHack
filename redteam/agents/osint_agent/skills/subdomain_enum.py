"""Enumeración pasiva de subdominios vía Certificate Transparency (crt.sh).

Técnica 100% pasiva y pública: no se envía ningún tráfico al target, solo
se consulta el log público de certificados. El helper de red fija la IP de
crt.sh, conserva Host/SNI y no sigue redirects.
"""

from __future__ import annotations

import json
import logging
from typing import Any

from redteam.core.guardrails import ScopePolicy, enforce_scope
from redteam.core.network import pinned_get

logger = logging.getLogger("redteam.osint.subdomain_enum")

CRT_SH_URL = "https://crt.sh/"


async def subdomain_enum(*, target: str, timeout: float = 15.0) -> dict[str, Any]:
    """Consulta crt.sh y devuelve los subdominios únicos vistos para `target`.

    Nota: esta función en sí no valida alcance; úsala siempre envuelta con
    `with_scope(policy)` (ver abajo) para exigir que `target` esté
    autorizado antes de hacer la petición de red.
    """
    resp = await pinned_get(
        CRT_SH_URL,
        params={"q": f"%.{target}", "output": "json"},
        timeout=timeout,
        max_bytes=5_000_000,
    )
    if resp.status_code != 200:
        raise RuntimeError(f"crt.sh returned HTTP {resp.status_code}")
    try:
        rows = resp.json()
    except json.JSONDecodeError:
        rows = []

    subdomains: set[str] = set()
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        name_value = row.get("name_value", "")
        for name in str(name_value).split("\n"):
            name = name.strip().lstrip("*.").lower().rstrip(".")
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
