"""DNS resolution abstractions.

Resolution is deliberately injected so tests can model rebinding, NXDOMAIN
and multi-address responses without touching the network.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from typing import Protocol, Sequence

from fsociety.security.authorization.models import parse_ip


class ResolutionError(RuntimeError):
    pass


class Resolver(Protocol):
    async def resolve(self, host: str, port: int = 443) -> tuple[str, ...]: ...


class SystemResolver:
    """Resolve A/AAAA records through the operating system resolver."""

    def __init__(self, *, timeout: float = 5.0) -> None:
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        self.timeout = timeout

    async def resolve(self, host: str, port: int = 443) -> tuple[str, ...]:
        literal = parse_ip(host)
        if literal is not None:
            return (str(literal),)
        loop = asyncio.get_running_loop()
        try:
            infos = await asyncio.wait_for(
                loop.getaddrinfo(
                    host,
                    port,
                    type=socket.SOCK_STREAM,
                    proto=socket.IPPROTO_TCP,
                ),
                timeout=self.timeout,
            )
        except (OSError, TimeoutError) as exc:
            raise ResolutionError(f"DNS resolution failed for {host!r}") from exc
        addresses: list[str] = []
        for info in infos:
            address = info[4][0]
            try:
                normalised = str(ipaddress.ip_address(address))
            except ValueError:
                continue
            if normalised not in addresses:
                addresses.append(normalised)
        if not addresses:
            raise ResolutionError(f"no usable addresses for {host!r}")
        return tuple(addresses)


class StaticResolver:
    """Deterministic resolver for tests and offline fixtures."""

    def __init__(self, records: dict[str, Sequence[str]]) -> None:
        self._records = {
            key.rstrip(".").lower(): tuple(values) for key, values in records.items()
        }
        self.calls: list[tuple[str, int]] = []

    async def resolve(self, host: str, port: int = 443) -> tuple[str, ...]:
        normalised = host.rstrip(".").lower()
        self.calls.append((normalised, port))
        literal = parse_ip(normalised)
        if literal is not None:
            return (str(literal),)
        values = self._records.get(normalised)
        if values is None:
            raise ResolutionError(f"no static record for {host!r}")
        return tuple(str(ipaddress.ip_address(value)) for value in values)
