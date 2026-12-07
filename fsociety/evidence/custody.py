"""Evidence custody services built on the durable evidence store."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from fsociety.domain.findings import FindingState
from fsociety.infrastructure.persistence.evidence_store import (
    Annotation,
    Ed25519Signer,
    EvidenceCheckpoint,
    EvidenceRecord,
    EvidenceSigner,
    EvidenceStore,
    HmacEvidenceSigner,
    verify_signature,
)

__all__ = [
    "Annotation",
    "Ed25519Signer",
    "EvidenceCheckpoint",
    "EvidenceCustodian",
    "EvidenceRecord",
    "EvidenceSigner",
    "EvidenceStore",
    "HmacEvidenceSigner",
    "verify_signature",
]


@dataclass(slots=True)
class EvidenceCustodian:
    """High-level façade used by agents and connectors.

    The custodian enforces that evidence is linked to an engagement and a
    collection method before it can be referenced by a finding.
    """

    store: EvidenceStore

    def record(
        self,
        *,
        engagement_id: str,
        kind: str,
        source: str,
        collection_method: str,
        content: bytes,
        confidence: float = 0.5,
        validation_state: FindingState | str = FindingState.OBSERVED,
        mission_id: str | None = None,
        agent_id: str | None = None,
        observed_at: str | None = None,
        media_type: str = "application/octet-stream",
        metadata: Mapping[str, Any] | None = None,
    ) -> EvidenceRecord:
        record = self.store.add_evidence(
            engagement_id=engagement_id,
            kind=kind,
            source=source,
            collection_method=collection_method,
            content=content,
            confidence=confidence,
            validation_state=validation_state,
            mission_id=mission_id,
            agent_id=agent_id,
            observed_at=observed_at,
            media_type=media_type,
            metadata=metadata,
        )
        self.store.verify(record.evidence_id)
        return record

    def record_text(self, *, content: str, media_type: str = "text/plain", **kwargs: Any) -> EvidenceRecord:
        return self.record(content=content.encode("utf-8"), media_type=media_type, **kwargs)

    def verify(self, evidence_id: str) -> bool:
        return self.store.verify(evidence_id)

    def annotate(self, evidence_id: str, *, author: str, text: str) -> Annotation:
        return self.store.annotate(evidence_id, author=author, text=text)

    def manifest(
        self, *, evidence_ids: Iterable[str] | None = None, engagement_id: str | None = None
    ) -> dict[str, Any]:
        return self.store.manifest(evidence_ids=evidence_ids, engagement_id=engagement_id)
