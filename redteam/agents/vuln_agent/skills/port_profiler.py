"""Wrapper de nmap para escaneo de puertos/servicios contra targets autorizados.

Invoca el binario `nmap` del sistema vía subprocess (no reimplementa un
scanner propio). Exige que el target esté en el alcance autorizado antes
de ejecutar nada: ver `redteam/core/guardrails.py`. Además resuelve y fija la
IP pública antes de invocar nmap para evitar DNS rebinding entre la
autorización y el escaneo.

Requiere tener `nmap` instalado y accesible en PATH.
"""

from __future__ import annotations

import asyncio
import re
import shutil
from typing import Any

from redteam.core.guardrails import ScopePolicy, enforce_scope
from redteam.core.network import resolve_public_ips


class NmapNotInstalled(RuntimeError):
    pass


_PORT_LINE_RE = re.compile(
    r"^(?P<port>\d+)/(?P<proto>\w+)\s+open\s+(?P<service>\S+)(?:\s+(?P<version>.*))?$"
)
_PORTS_SPEC_RE = re.compile(
    r"^(?:(?:top-1000)|(?:\d{1,5}(?:-\d{1,5})?)(?:,\d{1,5}(?:-\d{1,5})?)*)$"
)


def _validate_ports(ports: str) -> str:
    value = ports.strip()
    if not _PORTS_SPEC_RE.fullmatch(value):
        raise ValueError(
            "ports debe ser 'top-1000' o una lista/rango como '22,80,443' o '1-1024'"
        )
    for part in value.split(","):
        if part == "top-1000":
            continue
        bounds = part.split("-")
        if any(not 1 <= int(bound) <= 65535 for bound in bounds):
            raise ValueError(f"puerto fuera de rango: {part}")
        if len(bounds) == 2 and int(bounds[0]) > int(bounds[1]):
            raise ValueError(f"rango de puertos invertido: {part}")
    return value


async def port_profiler(*, target: str, ports: str = "top-1000") -> dict[str, Any]:
    if shutil.which("nmap") is None:
        raise NmapNotInstalled(
            "nmap no está instalado o no está en PATH. Instálalo para usar este skill."
        )
    ports = _validate_ports(ports)
    if target.startswith("-") or any(character.isspace() for character in target):
        raise ValueError(f"target inválido para nmap: {target!r}")
    addresses = await resolve_public_ips(target, 443)
    pinned = addresses[0]

    port_arg = ["--top-ports", "1000"] if ports == "top-1000" else ["-p", ports]
    cmd = ["nmap", "-sV", "-T4", *port_arg, pinned]

    proc = await asyncio.create_subprocess_exec(
        *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
    )
    stdout, stderr = await proc.communicate()
    if proc.returncode != 0:
        raise RuntimeError(f"nmap falló ({proc.returncode}): {stderr.decode(errors='ignore')}")

    open_ports: list[dict[str, Any]] = []
    for line in stdout.decode(errors="ignore").splitlines():
        match = _PORT_LINE_RE.match(line.strip())
        if match:
            open_ports.append(
                {
                    "port": int(match.group("port")),
                    "protocol": match.group("proto"),
                    "service": match.group("service"),
                    "version": (match.group("version") or "").strip() or None,
                }
            )

    return {"target": target, "scanned_ip": pinned, "open_ports": open_ports}


def with_scope(policy: ScopePolicy):
    return enforce_scope(policy)(port_profiler)
