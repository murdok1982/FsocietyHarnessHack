"""Fingerprinting pasivo: cabeceras HTTP públicas y robots.txt.

Una única petición GET estándar (sin manipulación de TLS/JA3, sin evadir
anti-bot). El helper de red fija la IP resuelta, conserva Host/SNI y rechaza
redirects para no escapar del alcance autorizado.
"""

from __future__ import annotations

from typing import Any

from redteam.core.guardrails import ScopePolicy, enforce_scope
from redteam.core.network import pinned_get


async def metadata_harvester(*, target: str, timeout: float = 10.0) -> dict[str, Any]:
    url = target if target.startswith(("http://", "https://")) else f"https://{target}"
    resp = await pinned_get(url, timeout=timeout, max_bytes=2_000_000)
    if resp.is_redirect:
        raise RuntimeError(
            "metadata_harvester refuses to follow redirects: "
            f"{resp.headers.get('location', '<missing>')}"
        )
    headers = dict(resp.headers)
    robots_txt: str | None = None
    robots_url = url.rstrip("/") + "/robots.txt"
    try:
        robots_resp = await pinned_get(
            robots_url, timeout=timeout, max_bytes=512_000
        )
        if robots_resp.status_code == 200 and not robots_resp.is_redirect:
            robots_txt = robots_resp.text
    except Exception:  # noqa: BLE001 - robots.txt is optional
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
