"""Pinned HTTP/DNS helper for the legacy redteam connectors.

This is the compatibility bridge to the new gateway.  It resolves once,
validates that every address is public (unless the target is an explicitly
authorized private literal), connects to the pinned IP while preserving Host
and TLS SNI, and refuses redirects by default.  New code should use
``fsociety.infrastructure.network.gateway.NetworkGateway`` directly.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from dataclasses import dataclass
from typing import Mapping
from urllib.parse import urlsplit

import httpx

from fsociety.security.authorization.scope import is_public_address


class LegacyNetworkError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class PinnedResponse:
    url: str
    status_code: int
    headers: Mapping[str, str]
    content: bytes
    pinned_ip: str

    @property
    def is_redirect(self) -> bool:
        return self.status_code in {301, 302, 303, 307, 308}

    @property
    def text(self) -> str:
        return self.content.decode("utf-8", errors="replace")

    def json(self):
        import json

        return json.loads(self.content)


def _normalise_host(host: str) -> str:
    literal = _parse_ip(host)
    if literal is not None:
        return str(literal)
    normalised = host.rstrip(".").lower()
    if not normalised:
        raise LegacyNetworkError("host is empty")
    return normalised


def _parse_ip(value: str):
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


async def resolve_public_ips(
    host: str, port: int = 443, *, allow_private_literal: bool = True
) -> tuple[str, ...]:
    literal = _parse_ip(host)
    if literal is not None:
        if not literal.is_global and not allow_private_literal:
            raise LegacyNetworkError(f"private address refused: {host}")
        return (str(literal),)
    loop = asyncio.get_running_loop()
    try:
        infos = await asyncio.wait_for(
            loop.getaddrinfo(host, port, type=socket.SOCK_STREAM), timeout=5.0
        )
    except (OSError, TimeoutError) as exc:
        raise LegacyNetworkError(f"DNS resolution failed for {host!r}") from exc
    addresses: list[str] = []
    for info in infos:
        address = str(ipaddress.ip_address(info[4][0]))
        if address not in addresses:
            addresses.append(address)
    if not addresses:
        raise LegacyNetworkError(f"no addresses for {host!r}")
    for address in addresses:
        if not is_public_address(address):
            raise LegacyNetworkError(
                f"{host!r} resolves to non-public address {address}; refusing"
            )
    return tuple(addresses)


async def pinned_get(
    url: str,
    *,
    params: Mapping[str, str] | None = None,
    timeout: float = 15.0,
    max_bytes: int = 5_000_000,
    headers: Mapping[str, str] | None = None,
    allow_redirects: bool = False,
) -> PinnedResponse:
    split = urlsplit(url)
    if split.scheme not in {"http", "https"} or not split.hostname:
        raise LegacyNetworkError("only http(s) URLs with a host are supported")
    host = _normalise_host(split.hostname)
    port = split.port or (443 if split.scheme == "https" else 80)
    addresses = await resolve_public_ips(host, port)
    pinned = addresses[0]
    literal = f"[{pinned}]" if ":" in pinned else pinned
    default_port = 443 if split.scheme == "https" else 80
    suffix = "" if port == default_port else f":{port}"
    target = split.path or "/"
    if split.query:
        target += f"?{split.query}"
    connection_url = f"{split.scheme}://{literal}{suffix}{target}"
    request_headers = dict(headers or {})
    request_headers["Host"] = host if port == default_port else f"{host}:{port}"
    extensions = {"sni_hostname": host} if split.scheme == "https" else {}
    async with httpx.AsyncClient(
        follow_redirects=allow_redirects,
        verify=True,
        timeout=timeout,
    ) as client:
        async with client.stream(
            "GET",
            connection_url,
            params=params,
            headers=request_headers,
            extensions=extensions,
        ) as response:
            chunks: list[bytes] = []
            total = 0
            async for chunk in response.aiter_bytes():
                total += len(chunk)
                if total > max_bytes:
                    raise LegacyNetworkError(
                        f"response exceeded {max_bytes} bytes; aborted"
                    )
                chunks.append(chunk)
            return PinnedResponse(
                url=url,
                status_code=response.status_code,
                headers=dict(response.headers),
                content=b"".join(chunks),
                pinned_ip=pinned,
            )


__all__ = [
    "LegacyNetworkError",
    "PinnedResponse",
    "pinned_get",
    "resolve_public_ips",
]
