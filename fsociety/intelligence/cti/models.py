"""CTI models: IOC normalization, TLP handling and provenance."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any
from urllib.parse import urlsplit

from fsociety.shared.ids import new_id

_HASH_RE = re.compile(r"^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$")
_DOMAIN_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class IocType(str, Enum):
    HASH = "hash"
    DOMAIN = "domain"
    IP = "ip"
    URL = "url"
    EMAIL = "email"


class Tlp(str, Enum):
    WHITE = "white"
    GREEN = "green"
    AMBER = "amber"
    AMBER_STRICT = "amber-strict"
    RED = "red"


_TLP_ORDER = {
    Tlp.WHITE: 0,
    Tlp.GREEN: 1,
    Tlp.AMBER: 2,
    Tlp.AMBER_STRICT: 3,
    Tlp.RED: 4,
}


class TlpPolicy:
    @staticmethod
    def can_share(source: Tlp, destination: Tlp) -> bool:
        """Sharing is allowed only to an equal or more restrictive TLP."""

        return _TLP_ORDER[destination] >= _TLP_ORDER[source]

    @staticmethod
    def parse(value: str) -> Tlp:
        normalised = value.strip().lower().replace("tlp:", "").replace("_", "-")
        if normalised in {"white", "clear"}:
            return Tlp.WHITE
        if normalised == "green":
            return Tlp.GREEN
        if normalised in {"amber", "amber-strict"}:
            return Tlp.AMBER_STRICT if normalised == "amber-strict" else Tlp.AMBER
        if normalised == "red":
            return Tlp.RED
        raise ValueError(f"unknown TLP: {value!r}")


def refang(value: str) -> str:
    return (
        value.strip()
        .replace("[.]", ".")
        .replace("(.)", ".")
        .replace("[:]", ":")
        .replace("[@]", "@")
        .replace("hxxps", "https")
        .replace("hxxp", "http")
    )


def normalize_ioc(value: str, ioc_type: IocType | str | None = None) -> tuple[IocType, str]:
    raw = refang(value)
    if not raw:
        raise ValueError("IOC value is empty")
    if ioc_type is not None:
        kind = IocType(ioc_type)
    elif _HASH_RE.fullmatch(raw):
        kind = IocType.HASH
    elif _EMAIL_RE.fullmatch(raw):
        kind = IocType.EMAIL
    elif raw.lower().startswith(("http://", "https://")):
        kind = IocType.URL
    else:
        try:
            ipaddress.ip_address(raw)
            kind = IocType.IP
        except ValueError:
            kind = IocType.DOMAIN
    if kind is IocType.HASH:
        if not _HASH_RE.fullmatch(raw):
            raise ValueError("invalid hash IOC")
        return kind, raw.lower()
    if kind is IocType.IP:
        return kind, str(ipaddress.ip_address(raw))
    if kind is IocType.DOMAIN:
        host = raw.rstrip(".").lower()
        if not host.isascii():
            host = host.encode("idna").decode("ascii")
        if not _DOMAIN_RE.fullmatch(host):
            raise ValueError(f"invalid domain IOC: {value!r}")
        return kind, host
    if kind is IocType.URL:
        split = urlsplit(raw)
        if split.scheme.lower() not in {"http", "https"} or not split.hostname:
            raise ValueError(f"invalid URL IOC: {value!r}")
        host = split.hostname.lower()
        return kind, f"{split.scheme.lower()}://{host}{split.path or '/'}"
    if kind is IocType.EMAIL:
        if not _EMAIL_RE.fullmatch(raw):
            raise ValueError(f"invalid email IOC: {value!r}")
        return kind, raw.lower()
    raise ValueError(f"unsupported IOC type: {kind}")


@dataclass(frozen=True, slots=True)
class Ioc:
    value: str
    ioc_type: IocType
    source: str
    confidence: float = 0.5
    tlp: Tlp = Tlp.AMBER
    tags: tuple[str, ...] = ()
    evidence_ids: tuple[str, ...] = ()
    first_seen: str | None = None
    ioc_id: str = field(default_factory=lambda: new_id("ioc"))

    def __post_init__(self) -> None:
        if not 0.0 <= float(self.confidence) <= 1.0:
            raise ValueError("IOC confidence must be between 0 and 1")
        if not self.source.strip():
            raise ValueError("IOC source is required")

    @classmethod
    def create(
        cls,
        value: str,
        *,
        source: str,
        ioc_type: IocType | str | None = None,
        confidence: float = 0.5,
        tlp: Tlp | str = Tlp.AMBER,
        tags: tuple[str, ...] = (),
        evidence_ids: tuple[str, ...] = (),
        first_seen: str | None = None,
    ) -> "Ioc":
        kind, normalised = normalize_ioc(value, ioc_type)
        return cls(
            value=normalised,
            ioc_type=kind,
            source=source,
            confidence=float(confidence),
            tlp=TlpPolicy.parse(tlp) if isinstance(tlp, str) else tlp,
            tags=tuple(tags),
            evidence_ids=tuple(evidence_ids),
            first_seen=first_seen or datetime.now(timezone.utc).isoformat(),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "ioc_id": self.ioc_id,
            "value": self.value,
            "ioc_type": self.ioc_type.value,
            "source": self.source,
            "confidence": float(self.confidence),
            "tlp": self.tlp.value,
            "tags": list(self.tags),
            "evidence_ids": list(self.evidence_ids),
            "first_seen": self.first_seen,
        }


__all__ = [
    "Ioc",
    "IocType",
    "Tlp",
    "TlpPolicy",
    "normalize_ioc",
    "refang",
]
