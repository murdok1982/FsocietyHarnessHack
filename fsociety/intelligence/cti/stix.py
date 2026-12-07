"""Minimal, safe STIX 2.1 indicator parsing.

Only indicator patterns needed for IOC extraction are supported.  Unsupported
patterns are skipped and reported in ``errors``; they are never guessed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Mapping

from fsociety.intelligence.cti.models import Ioc, IocType, Tlp


@dataclass(frozen=True, slots=True)
class StixParseResult:
    iocs: tuple[Ioc, ...] = ()
    errors: tuple[str, ...] = ()


_PATTERN_RE = re.compile(
    r"\[(?P<object>[a-z0-9-]+):value\s*=\s*'(?P<value>[^']+)'\]", re.IGNORECASE
)
_OBJECT_TYPES = {
    "ipv4-addr": IocType.IP,
    "ipv6-addr": IocType.IP,
    "domain-name": IocType.DOMAIN,
    "url": IocType.URL,
    "email-addr": IocType.EMAIL,
    "file": None,  # hashes need a dedicated pattern; skipped without guessing
}


def parse_stix_bundle(
    bundle: Mapping[str, Any],
    *,
    source: str = "stix",
    tlp: Tlp = Tlp.AMBER,
    default_confidence: float = 0.6,
) -> StixParseResult:
    if not isinstance(bundle, Mapping) or bundle.get("type") not in {"bundle", None}:
        return StixParseResult(errors=("not a STIX 2.1 bundle",))
    return parse_stix_objects(
        bundle.get("objects", []),
        source=source,
        tlp=tlp,
        default_confidence=default_confidence,
    )


def parse_stix_objects(
    objects: Any,
    *,
    source: str = "stix",
    tlp: Tlp = Tlp.AMBER,
    default_confidence: float = 0.6,
) -> StixParseResult:
    if not isinstance(objects, list):
        return StixParseResult(errors=("STIX objects must be a list",))
    iocs: list[Ioc] = []
    errors: list[str] = []
    for obj in objects:
        if not isinstance(obj, Mapping) or obj.get("type") != "indicator":
            continue
        pattern = str(obj.get("pattern", ""))
        match = _PATTERN_RE.search(pattern)
        if not match:
            errors.append(f"unsupported indicator pattern: {pattern[:80]}")
            continue
        object_type = match.group("object").lower()
        if object_type not in _OBJECT_TYPES or _OBJECT_TYPES[object_type] is None:
            errors.append(f"unsupported STIX object type: {object_type}")
            continue
        try:
            ioc = Ioc.create(
                match.group("value"),
                source=source,
                ioc_type=_OBJECT_TYPES[object_type],
                confidence=float(obj.get("confidence", int(default_confidence * 100))) / 100.0,
                tlp=tlp,
                tags=tuple(str(tag) for tag in obj.get("labels", [])),
                first_seen=obj.get("created"),
            )
        except ValueError as exc:
            errors.append(f"invalid indicator: {exc}")
            continue
        iocs.append(ioc)
    return StixParseResult(iocs=tuple(iocs), errors=tuple(errors))
