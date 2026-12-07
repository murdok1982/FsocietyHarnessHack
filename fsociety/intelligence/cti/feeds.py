"""CTI feed interfaces (TAXII/MISP) without implicit network access.

Concrete feeds must use the network gateway and an explicit passive operation.
The protocol keeps feed configuration, provenance and TLP explicit.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from fsociety.intelligence.cti.models import Ioc, Tlp


@dataclass(frozen=True, slots=True)
class FeedConfig:
    name: str
    url: str
    tlp: Tlp
    enabled: bool = False
    token_env: str = ""


class CtiFeed(Protocol):
    config: FeedConfig

    async def fetch(self) -> tuple[Ioc, ...]: ...


class TaxiiFeed(Protocol):
    async def fetch_collection(self, collection_id: str) -> tuple[Ioc, ...]: ...


class MispFeed(Protocol):
    async def fetch_events(self, *, tags: tuple[str, ...] = ()) -> tuple[Ioc, ...]: ...
