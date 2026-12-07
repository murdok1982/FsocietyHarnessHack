"""OSINT adapters using the authorized network gateway.

Adapters never perform their own DNS/HTTP calls.  They receive a gateway and
the caller's authorization context, and they request an explicit passive
operation for the source host.  Raw responses are returned so the engine can
store them as evidence.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote

from fsociety.infrastructure.network.gateway import NetworkGateway, NetworkResponse
from fsociety.intelligence.osint.models import (
    AdapterResult,
    Observation,
    SourceInfo,
    SourceQuality,
)
from fsociety.security.authorization.models import AuthorizationContext, Operation
from fsociety.security.authorization.resolver import Resolver


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _observation(
    kind: str,
    value: str,
    source: SourceInfo,
    *,
    confidence: float = 0.8,
    metadata: dict[str, Any] | None = None,
) -> Observation:
    return Observation(
        kind=kind,
        value=value,
        source=source.name,
        quality=source.quality,
        confidence=confidence,
        collected_at=_now(),
        metadata=metadata or {},
    )


class CertificateTransparencyAdapter:
    source = SourceInfo(
        name="crt.sh",
        description="Public Certificate Transparency log search",
        quality=SourceQuality.HIGH,
        rate_limit="public service; be conservative",
        url="https://crt.sh/",
    )

    async def collect(self, target: str, context: Any) -> AdapterResult:
        gateway: NetworkGateway = context.gateway
        auth: AuthorizationContext = context.authorization_context
        url = f"https://crt.sh/?q=%25.{quote(target)}&output=json"
        try:
            response = await gateway.get(
                url,
                context=auth,
                operation=Operation.PASSIVE_OSINT,
                max_bytes=5_000_000,
            )
        except Exception as exc:  # noqa: BLE001 - adapter boundary
            return AdapterResult(source=self.source, errors=(str(exc),))
        if response.status_code != 200:
            return AdapterResult(
                source=self.source,
                errors=(f"crt.sh returned HTTP {response.status_code}",),
                raw_content=response.content,
            )
        try:
            rows = json.loads(response.content)
        except json.JSONDecodeError:
            return AdapterResult(
                source=self.source,
                errors=("crt.sh returned invalid JSON",),
                raw_content=response.content,
            )
        names: set[str] = set()
        if isinstance(rows, list):
            for row in rows:
                if not isinstance(row, dict):
                    continue
                for name in str(row.get("name_value", "")).split("\n"):
                    clean = name.strip().lstrip("*.").lower().rstrip(".")
                    if clean == target or clean.endswith("." + target):
                        names.add(clean)
        observations = tuple(
            _observation("subdomain", name, self.source, confidence=0.9)
            for name in sorted(names)
        )
        return AdapterResult(
            source=self.source,
            observations=observations,
            raw_content=response.content,
            collected_at=_now(),
        )


class HttpMetadataAdapter:
    source = SourceInfo(
        name="http-headers",
        description="Public HTTP response metadata for an authorized target",
        quality=SourceQuality.MEDIUM,
        rate_limit="one request per target per run",
        url="",
    )

    async def collect(self, target: str, context: Any) -> AdapterResult:
        gateway: NetworkGateway = context.gateway
        auth: AuthorizationContext = context.authorization_context
        url = f"https://{target}/"
        try:
            response = await gateway.get(
                url,
                context=auth,
                operation=Operation.PASSIVE_OSINT,
                max_bytes=2_000_000,
            )
        except Exception as exc:  # noqa: BLE001
            return AdapterResult(source=self.source, errors=(str(exc),))
        wanted = {"server", "x-powered-by", "via", "x-aspnet-version", "content-type"}
        observations = tuple(
            _observation(
                "http_header",
                f"{key}: {value}",
                self.source,
                confidence=0.7,
                metadata={"header": key},
            )
            for key, value in response.headers.items()
            if key.lower() in wanted
        )
        return AdapterResult(
            source=self.source,
            observations=observations,
            raw_content=response.content,
            collected_at=_now(),
        )


class DnsAdapter:
    source = SourceInfo(
        name="dns",
        description="Authorized DNS resolution for A/AAAA records",
        quality=SourceQuality.HIGH,
        rate_limit="resolver default",
    )

    def __init__(self, resolver: Resolver) -> None:
        self.resolver = resolver

    async def collect(self, target: str, context: Any) -> AdapterResult:
        authorization = context.authorization
        auth: AuthorizationContext = context.authorization_context
        dns_context = AuthorizationContext(
            request_id=auth.request_id,
            tenant_id=auth.tenant_id,
            engagement_id=auth.engagement_id,
            principal_id=auth.principal_id,
            operation=Operation.DNS_RESOLVE,
            target=target,
            mission_id=auth.mission_id,
            metadata=auth.metadata,
        )
        decision = authorization.authorize(dns_context)
        if not decision.allowed:
            return AdapterResult(source=self.source, errors=(decision.explanation,))
        try:
            addresses = await self.resolver.resolve(target, 443)
        except Exception as exc:  # noqa: BLE001
            return AdapterResult(source=self.source, errors=(str(exc),))
        observations = tuple(
            _observation("ip_address", address, self.source, confidence=1.0)
            for address in addresses
        )
        return AdapterResult(source=self.source, observations=observations)


__all__ = [
    "CertificateTransparencyAdapter",
    "DnsAdapter",
    "HttpMetadataAdapter",
]
