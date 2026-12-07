"""MISP REST search client over the authorized gateway."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from fsociety.infrastructure.network.gateway import NetworkGateway
from fsociety.intelligence.cti.models import Ioc, IocType, Tlp, TlpPolicy
from fsociety.security.authorization.models import AuthorizationContext, Operation

_MISP_TYPES = {
    "ip-src": IocType.IP,
    "ip-dst": IocType.IP,
    "domain": IocType.DOMAIN,
    "hostname": IocType.DOMAIN,
    "url": IocType.URL,
    "email-src": IocType.EMAIL,
    "email-dst": IocType.EMAIL,
    "sha256": IocType.HASH,
    "sha1": IocType.HASH,
    "md5": IocType.HASH,
}


@dataclass(frozen=True, slots=True)
class MispResult:
    iocs: tuple[Ioc, ...] = ()
    errors: tuple[str, ...] = ()


def _tlp_from_tags(tags: list[Any]) -> Tlp:
    for tag in tags:
        name = str(tag.get("name", "")) if isinstance(tag, Mapping) else str(tag)
        if name.lower().startswith("tlp:"):
            try:
                return TlpPolicy.parse(name)
            except ValueError:
                continue
    return Tlp.AMBER


def parse_misp_attributes(
    payload: Mapping[str, Any], *, source: str = "misp"
) -> MispResult:
    attributes = payload.get("response", {}).get("Attribute", [])
    errors: list[str] = []
    iocs: list[Ioc] = []
    for attribute in attributes if isinstance(attributes, list) else []:
        if not isinstance(attribute, Mapping):
            continue
        misp_type = str(attribute.get("type", "")).lower()
        ioc_type = _MISP_TYPES.get(misp_type)
        if ioc_type is None:
            errors.append(f"unsupported MISP type: {misp_type}")
            continue
        try:
            iocs.append(
                Ioc.create(
                    str(attribute.get("value", "")),
                    source=source,
                    ioc_type=ioc_type,
                    confidence=0.6,
                    tlp=_tlp_from_tags(list(attribute.get("Tag", []) or [])),
                    tags=(misp_type,),
                    first_seen=attribute.get("first_seen"),
                )
            )
        except ValueError as exc:
            errors.append(f"invalid MISP attribute: {exc}")
    return MispResult(iocs=tuple(iocs), errors=tuple(errors))


class MispClient:
    def __init__(
        self,
        gateway: NetworkGateway,
        *,
        base_url: str,
        context: AuthorizationContext,
        api_key: str = "",
    ) -> None:
        self.gateway = gateway
        self.base_url = base_url.rstrip("/")
        self.context = context
        self.api_key = api_key

    async def fetch_events(self, *, tags: tuple[str, ...] = ()) -> MispResult:
        url = f"{self.base_url}/attributes/restSearch"
        headers = {"Accept": "application/json", "Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = self.api_key
        body = {"returnFormat": "json", "tags": list(tags)} if tags else {"returnFormat": "json"}
        import json

        try:
            response = await self.gateway.post(
                url,
                context=self.context,
                operation=Operation.PASSIVE_OSINT,
                headers=headers,
                content=json.dumps(body).encode("utf-8"),
                max_bytes=10_000_000,
            )
        except Exception as exc:  # noqa: BLE001
            return MispResult(errors=(f"{type(exc).__name__}: {exc}",))
        if response.status_code != 200:
            return MispResult(errors=(f"MISP returned HTTP {response.status_code}",))
        try:
            payload = response.json()
        except ValueError:
            return MispResult(errors=("MISP returned invalid JSON",))
        return parse_misp_attributes(payload, source="misp")
