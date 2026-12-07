"""Fingerprinting pasivo: cabeceras HTTP públicas y robots.txt.

Una única petición GET estándar (sin manipulación de TLS/JA3, sin evadir
anti-bot). Cualquier navegador hace exactamente esto al visitar la página;
el único añadido es estructurar la respuesta para el pipeline de misión.
"""

from __future__ import annotations

from typing import Any

import httpx

from redteam.core.guardrails import ScopePolicy, enforce_scope


async def metadata_harvester(*, target: str, timeout: float = 10.0) -> dict[str, Any]:
    url = target if target.startswith(("http://", "https://")) else f"https://{target}"
    headers: dict[str, str] = {}
    robots_txt: str | None = None

    async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
        resp = await client.get(url)
        if resp.is_redirect:
            raise RuntimeError(
                "metadata_harvester refuses to follow redirects: "
                f"{resp.headers.get('location', '<missing>')}"
            )
        headers = dict(resp.headers)

        robots_url = url.rstrip("/") + "/robots.txt"
        try:
            robots_resp = await client.get(robots_url)
            if robots_resp.status_code == 200:
                robots_txt = robots_resp.text
        except httpx.HTTPError:
            robots_txt = None

    return {
        "target": target,
        "headers": {
            k: v
            for k, v in headers.items()
            if k.lower() in {"server", "x-powered-by", "via", "x-aspnet-version"}
        },
        "robots_txt": robots_txt,
    }


def with_scope(policy: ScopePolicy):
    return enforce_scope(policy)(metadata_harvester)
