"""TAXII 2.1 client over the authorized gateway.

Only the object collection endpoint is implemented.  Authentication tokens are
provided by the caller and never logged; the gateway redacts them in audit.
"""

from __future__ import annotations

from dataclasses import dataclass

from fsociety.infrastructure.network.gateway import NetworkGateway
from fsociety.intelligence.cti.models import Ioc, Tlp
from fsociety.intelligence.cti.stix import parse_stix_objects
from fsociety.security.authorization.models import AuthorizationContext, Operation


@dataclass(frozen=True, slots=True)
class TaxiiResult:
    iocs: tuple[Ioc, ...] = ()
    errors: tuple[str, ...] = ()


class TaxiiClient:
    def __init__(
        self,
        gateway: NetworkGateway,
        *,
        base_url: str,
        context: AuthorizationContext,
        token: str = "",
        tlp: Tlp = Tlp.AMBER,
    ) -> None:
        self.gateway = gateway
        self.base_url = base_url.rstrip("/")
        self.context = context
        self.token = token
        self.tlp = tlp

    async def fetch_collection(self, collection_id: str) -> TaxiiResult:
        url = f"{self.base_url}/collections/{collection_id}/objects/"
        headers = {"Accept": "application/taxii+json;version=2.1"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        try:
            response = await self.gateway.get(
                url,
                context=self.context,
                operation=Operation.PASSIVE_OSINT,
                headers=headers,
                max_bytes=10_000_000,
            )
        except Exception as exc:  # noqa: BLE001 - feed boundary
            return TaxiiResult(errors=(f"{type(exc).__name__}: {exc}",))
        if response.status_code != 200:
            return TaxiiResult(errors=(f"TAXII returned HTTP {response.status_code}",))
        try:
            payload = response.json()
        except ValueError:
            return TaxiiResult(errors=("TAXII returned invalid JSON",))
        objects = payload.get("objects", []) if isinstance(payload, dict) else []
        parsed = parse_stix_objects(
            objects, source=f"taxii:{collection_id}", tlp=self.tlp
        )
        return TaxiiResult(iocs=parsed.iocs, errors=parsed.errors)
