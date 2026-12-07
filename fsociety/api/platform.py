"""Composition root for the v2 API platform services."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from fsociety.agents.registry import AgentRegistry
from fsociety.assessment.attack_surface import AttackSurfaceService
from fsociety.config import PlatformSettings
from fsociety.evidence.custody import EvidenceCustodian
from fsociety.infrastructure.network.gateway import NetworkGateway
from fsociety.infrastructure.persistence.event_store import EventStore
from fsociety.infrastructure.persistence.evidence_store import EvidenceStore
from fsociety.infrastructure.persistence.sqlite import SqliteDatabase
from fsociety.intelligence.cti.repository import CtiRepository
from fsociety.intelligence.osint.adapters import (
    CertificateTransparencyAdapter,
    DnsAdapter,
    HttpMetadataAdapter,
)
from fsociety.intelligence.osint.engine import OsintEngine
from fsociety.memory.hybrid import HybridMemoryStore
from fsociety.observability.metrics import MetricsRegistry
from fsociety.security.authorization.audit import SqliteAuditLog
from fsociety.security.authorization.engine import AuthorizationPolicyEngine
from fsociety.security.authorization.resolver import SystemResolver
from fsociety.security.authorization.signing import SigningKey
from fsociety.shared.errors import ConfigurationError


@dataclass(slots=True)
class PlatformServices:
    settings: PlatformSettings
    authorization: AuthorizationPolicyEngine
    event_store: EventStore
    evidence_store: EvidenceStore
    audit_log: SqliteAuditLog
    metrics: MetricsRegistry
    attack_surface: AttackSurfaceService
    cti: CtiRepository
    memory: HybridMemoryStore
    agents: AgentRegistry
    gateway: NetworkGateway
    resolver: SystemResolver
    evidence: EvidenceCustodian
    osint: OsintEngine

    def health(self) -> dict[str, Any]:
        return {
            "environment": self.settings.environment.value,
            "events": self.event_store.count(),
            "event_chain_valid": self.event_store.verify_chain(),
            "evidence": len(self.evidence_store.list_evidence(limit=5000)),
            "audit_chain_valid": self.audit_log.verify_chain(),
            "dead_letters": len(self.event_store.list_dead_letters(limit=1000)),
        }


def build_platform_services(settings: PlatformSettings | None = None) -> PlatformServices:
    resolved = settings or PlatformSettings.from_env()
    if len(resolved.authorization_secret.encode("utf-8")) < 32:
        raise ConfigurationError(
            "FSOCIETY_AUTHORIZATION_SECRET (>=32 bytes) is required for the v2 API"
        )
    resolved.ensure_directories()
    audit_db = SqliteDatabase(resolved.audit_db_path)
    audit = SqliteAuditLog(audit_db)
    key = SigningKey.from_text(
        resolved.authorization_secret, key_id=resolved.authorization_key_id
    )
    authorization = AuthorizationPolicyEngine(
        signing_key=key,
        audit_log=audit,
        allow_private=resolved.allow_private_targets,
        require_resolved_ip_scope=resolved.require_resolved_ip_scope,
    )
    gateway = NetworkGateway(authorization, audit_log=audit)
    resolver = SystemResolver()
    evidence = EvidenceCustodian(EvidenceStore(resolved.evidence_db_path))
    osint = OsintEngine(
        [
            CertificateTransparencyAdapter(),
            HttpMetadataAdapter(),
            DnsAdapter(resolver),
        ],
        evidence=evidence,
    )
    return PlatformServices(
        settings=resolved,
        authorization=authorization,
        event_store=EventStore(resolved.event_db_path),
        evidence_store=EvidenceStore(resolved.evidence_db_path),
        audit_log=audit,
        metrics=MetricsRegistry(),
        attack_surface=AttackSurfaceService(resolved.data_dir / "attack_surface.db"),
        cti=CtiRepository(resolved.data_dir / "cti.db"),
        memory=HybridMemoryStore(resolved.data_dir / "memory.db"),
        agents=AgentRegistry(),
        gateway=gateway,
        resolver=resolver,
        evidence=evidence,
        osint=osint,
    )


__all__ = ["PlatformServices", "build_platform_services"]
