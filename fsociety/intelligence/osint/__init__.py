"""OSINT intelligence engine."""

from __future__ import annotations

from fsociety.intelligence.osint.adapters import (
    CertificateTransparencyAdapter,
    DnsAdapter,
    HttpMetadataAdapter,
)
from fsociety.intelligence.osint.engine import OsintEngine, OsintExecutionContext
from fsociety.intelligence.osint.models import (
    AdapterResult,
    AdapterStatus,
    CollectionReport,
    Observation,
    OsintAdapter,
    SourceInfo,
    SourceQuality,
)

__all__ = [
    "AdapterResult",
    "AdapterStatus",
    "CertificateTransparencyAdapter",
    "CollectionReport",
    "DnsAdapter",
    "HttpMetadataAdapter",
    "Observation",
    "OsintAdapter",
    "OsintEngine",
    "OsintExecutionContext",
    "SourceInfo",
    "SourceQuality",
]
