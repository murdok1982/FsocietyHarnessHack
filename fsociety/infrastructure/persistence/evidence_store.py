"""Evidence custody with immutable content and signed manifests.

Evidence content is stored as an immutable blob.  Annotations are
append-only and hash-chained.  Checkpoints sign a canonical manifest with
Ed25519 when ``cryptography`` is available; an explicitly labelled
HMAC-SHA256 fallback is used only when it is not.  The algorithm is stored
with every checkpoint so integrity is never silently downgraded.
"""

from __future__ import annotations

import base64
import json
import os
import sqlite3
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Protocol

from fsociety.domain.findings import FindingState
from fsociety.infrastructure.persistence.sqlite import SqliteDatabase
from fsociety.shared.canonical import canonical_json, sha256_bytes
from fsociety.shared.errors import EvidenceIntegrityError, NotFoundError
from fsociety.shared.ids import new_id

_SCHEMA = """
CREATE TABLE IF NOT EXISTS evidence (
    evidence_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    mission_id TEXT,
    kind TEXT NOT NULL,
    source TEXT NOT NULL,
    collection_method TEXT NOT NULL,
    collected_at TEXT NOT NULL,
    observed_at TEXT,
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL,
    media_type TEXT NOT NULL,
    content BLOB,
    validation_state TEXT NOT NULL,
    confidence REAL NOT NULL,
    agent_id TEXT,
    metadata_json TEXT NOT NULL,
    tombstoned INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_evidence_engagement ON evidence(engagement_id, created_at);
CREATE INDEX IF NOT EXISTS idx_evidence_hash ON evidence(sha256);

CREATE TABLE IF NOT EXISTS evidence_annotations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id TEXT NOT NULL REFERENCES evidence(evidence_id) ON DELETE CASCADE,
    author TEXT NOT NULL,
    text TEXT NOT NULL,
    created_at TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_annotations_evidence ON evidence_annotations(evidence_id, id);

CREATE TABLE IF NOT EXISTS evidence_access (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    purpose TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence_checkpoints (
    checkpoint_id TEXT PRIMARY KEY,
    engagement_id TEXT,
    manifest_json TEXT NOT NULL,
    manifest_sha256 TEXT NOT NULL,
    signature_b64 TEXT NOT NULL,
    algorithm TEXT NOT NULL,
    public_key TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""


class EvidenceSigner(Protocol):
    algorithm: str
    public_key: str

    def sign(self, data: bytes) -> bytes: ...


@dataclass(frozen=True, slots=True)
class Ed25519Signer:
    private_key: Any
    algorithm: str = "ed25519"
    public_key: str = field(default="", init=False)

    def __post_init__(self) -> None:
        from cryptography.hazmat.primitives import serialization

        public = self.private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        object.__setattr__(self, "public_key", public.hex())

    @classmethod
    def generate(cls) -> "Ed25519Signer":
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        return cls(Ed25519PrivateKey.generate())

    @classmethod
    def from_private_bytes(cls, value: bytes) -> "Ed25519Signer":
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        return cls(Ed25519PrivateKey.from_private_bytes(value))

    @classmethod
    def load_or_create(cls, path: str | Path) -> "Ed25519Signer":
        source = Path(path)
        if source.exists():
            return cls.from_private_bytes(base64.b64decode(source.read_text().strip()))
        signer = cls.generate()
        source.parent.mkdir(parents=True, exist_ok=True)
        source.write_text(
            base64.b64encode(
                signer.private_key.private_bytes_raw()
                if hasattr(signer.private_key, "private_bytes_raw")
                else _raw_private_bytes(signer.private_key)
            ).decode("ascii"),
            encoding="ascii",
        )
        os.chmod(source, 0o600)
        return signer

    def sign(self, data: bytes) -> bytes:
        return self.private_key.sign(data)


def _raw_private_bytes(key: Any) -> bytes:
    from cryptography.hazmat.primitives import serialization

    return key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )


@dataclass(frozen=True, slots=True)
class HmacEvidenceSigner:
    secret: bytes
    key_id: str = "local-evidence"
    algorithm: str = "hmac-sha256-fallback"

    def __post_init__(self) -> None:
        if len(self.secret) < 32:
            raise ValueError("evidence HMAC secret must be at least 32 bytes")
        if not self.key_id.strip():
            raise ValueError("key_id is required")

    @property
    def public_key(self) -> str:
        return f"hmac:{self.key_id}"

    def sign(self, data: bytes) -> bytes:
        import hmac

        return hmac.new(self.secret, data, "sha256").digest()


def verify_signature(
    *, algorithm: str, public_key: str, data: bytes, signature: bytes, signer: EvidenceSigner
) -> bool:
    if algorithm != signer.algorithm:
        raise EvidenceIntegrityError(
            f"checkpoint algorithm {algorithm!r} cannot be verified by {signer.algorithm!r}"
        )
    if algorithm == "ed25519":
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key)).verify(
                signature, data
            )
            return True
        except InvalidSignature:
            return False
    else:
        import hmac

        expected = signer.sign(data)
        return hmac.compare_digest(expected, signature)


@dataclass(frozen=True, slots=True)
class EvidenceRecord:
    evidence_id: str
    engagement_id: str
    mission_id: str | None
    kind: str
    source: str
    collection_method: str
    collected_at: str
    observed_at: str | None
    sha256: str
    size: int
    media_type: str
    validation_state: FindingState
    confidence: float
    agent_id: str | None
    metadata: Mapping[str, Any]
    tombstoned: bool
    content: bytes | None = None

    def to_dict(self, *, include_content: bool = False) -> dict[str, Any]:
        data = {
            "evidence_id": self.evidence_id,
            "engagement_id": self.engagement_id,
            "mission_id": self.mission_id,
            "kind": self.kind,
            "source": self.source,
            "collection_method": self.collection_method,
            "collected_at": self.collected_at,
            "observed_at": self.observed_at,
            "sha256": self.sha256,
            "size": self.size,
            "media_type": self.media_type,
            "validation_state": self.validation_state.value,
            "confidence": self.confidence,
            "agent_id": self.agent_id,
            "metadata": dict(self.metadata),
            "tombstoned": self.tombstoned,
        }
        if include_content:
            data["content_b64"] = (
                base64.b64encode(self.content).decode("ascii") if self.content else None
            )
        return data


@dataclass(frozen=True, slots=True)
class Annotation:
    annotation_id: int
    evidence_id: str
    author: str
    text: str
    created_at: str
    prev_hash: str
    entry_hash: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "annotation_id": self.annotation_id,
            "evidence_id": self.evidence_id,
            "author": self.author,
            "text": self.text,
            "created_at": self.created_at,
            "prev_hash": self.prev_hash,
            "entry_hash": self.entry_hash,
        }


@dataclass(frozen=True, slots=True)
class EvidenceCheckpoint:
    checkpoint_id: str
    engagement_id: str | None
    manifest_sha256: str
    signature_b64: str
    algorithm: str
    public_key: str
    created_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "checkpoint_id": self.checkpoint_id,
            "engagement_id": self.engagement_id,
            "manifest_sha256": self.manifest_sha256,
            "signature_b64": self.signature_b64,
            "algorithm": self.algorithm,
            "public_key": self.public_key,
            "created_at": self.created_at,
        }


class EvidenceStore:
    def __init__(
        self,
        path: str | SqliteDatabase,
        *,
        max_content_bytes: int = 50_000_000,
    ) -> None:
        self.db = path if isinstance(path, SqliteDatabase) else SqliteDatabase(path)
        self.max_content_bytes = int(max_content_bytes)
        self._lock = threading.RLock()
        self.db.executescript(_SCHEMA)

    def add_evidence(
        self,
        *,
        engagement_id: str,
        kind: str,
        source: str,
        collection_method: str,
        content: bytes,
        validation_state: FindingState | str = FindingState.OBSERVED,
        confidence: float = 0.5,
        mission_id: str | None = None,
        agent_id: str | None = None,
        observed_at: str | None = None,
        media_type: str = "application/octet-stream",
        metadata: Mapping[str, Any] | None = None,
    ) -> EvidenceRecord:
        if not isinstance(content, bytes):
            raise ValueError("evidence content must be bytes")
        if not content:
            raise ValueError("evidence content cannot be empty")
        if len(content) > self.max_content_bytes:
            raise ValueError("evidence content exceeds the configured limit")
        if not engagement_id.strip() or not source.strip() or not collection_method.strip():
            raise ValueError("engagement_id, source and collection_method are required")
        if not 0.0 <= float(confidence) <= 1.0:
            raise ValueError("confidence must be between 0 and 1")
        evidence_id = new_id("evidence")
        digest = sha256_bytes(content)
        collected_at = datetime.now(timezone.utc).isoformat()
        row = (
            evidence_id,
            engagement_id,
            mission_id,
            kind,
            source,
            collection_method,
            collected_at,
            observed_at,
            digest,
            len(content),
            media_type,
            content,
            FindingState(validation_state).value,
            float(confidence),
            agent_id,
            canonical_json(dict(metadata or {})).decode("utf-8"),
            collected_at,
        )
        self.db.execute(
            "INSERT INTO evidence (evidence_id, engagement_id, mission_id, kind, source, "
            "collection_method, collected_at, observed_at, sha256, size, media_type, "
            "content, validation_state, confidence, agent_id, metadata_json, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            row,
        )
        return EvidenceRecord(
            evidence_id=evidence_id,
            engagement_id=engagement_id,
            mission_id=mission_id,
            kind=kind,
            source=source,
            collection_method=collection_method,
            collected_at=collected_at,
            observed_at=observed_at,
            sha256=digest,
            size=len(content),
            media_type=media_type,
            validation_state=FindingState(validation_state),
            confidence=float(confidence),
            agent_id=agent_id,
            metadata=dict(metadata or {}),
            tombstoned=False,
        )

    def metadata(self, evidence_id: str) -> EvidenceRecord:
        row = self.db.fetchone(
            "SELECT * FROM evidence WHERE evidence_id = ?", (evidence_id,)
        )
        if row is None:
            raise NotFoundError(f"evidence not found: {evidence_id}")
        return self._from_row(row)

    def read(self, evidence_id: str, *, actor: str, purpose: str | None = None) -> EvidenceRecord:
        self._log_access(evidence_id, actor, "read", purpose)
        return self.metadata(evidence_id)

    def content(self, evidence_id: str, *, actor: str, purpose: str | None = None) -> bytes:
        record = self.read(evidence_id, actor=actor, purpose=purpose)
        if record.tombstoned or record.content is None:
            raise EvidenceIntegrityError(f"evidence has been purged: {evidence_id}")
        return record.content

    def verify(self, evidence_id: str) -> bool:
        record = self.metadata(evidence_id)
        if record.tombstoned:
            return False
        if record.content is None:
            raise EvidenceIntegrityError("evidence content is unavailable")
        actual = sha256_bytes(record.content)
        if actual != record.sha256 or len(record.content) != record.size:
            raise EvidenceIntegrityError(
                f"evidence hash mismatch for {evidence_id}: expected {record.sha256}, got {actual}"
            )
        return True

    def annotate(self, evidence_id: str, *, author: str, text: str) -> Annotation:
        if not author.strip() or not text.strip():
            raise ValueError("author and text are required")
        record = self.metadata(evidence_id)
        if record.tombstoned:
            raise EvidenceIntegrityError("cannot annotate purged evidence")
        with self._lock, self.db.transaction() as connection:
            previous_row = connection.execute(
                "SELECT entry_hash FROM evidence_annotations WHERE evidence_id = ? "
                "ORDER BY id DESC LIMIT 1",
                (evidence_id,),
            ).fetchone()
            previous = str(previous_row["entry_hash"]) if previous_row else "0" * 64
            created_at = datetime.now(timezone.utc).isoformat()
            entry_hash = sha256_bytes(
                canonical_json(
                    {
                        "prev_hash": previous,
                        "evidence_id": evidence_id,
                        "author": author,
                        "text": text,
                        "created_at": created_at,
                    }
                )
            )
            cursor = connection.execute(
                "INSERT INTO evidence_annotations (evidence_id, author, text, created_at, "
                "prev_hash, entry_hash) VALUES (?, ?, ?, ?, ?, ?)",
                (evidence_id, author, text, created_at, previous, entry_hash),
            )
            annotation_id = int(cursor.lastrowid)
        return Annotation(
            annotation_id=annotation_id,
            evidence_id=evidence_id,
            author=author,
            text=text,
            created_at=created_at,
            prev_hash=previous,
            entry_hash=entry_hash,
        )

    def annotations(self, evidence_id: str) -> list[Annotation]:
        rows = self.db.fetchall(
            "SELECT * FROM evidence_annotations WHERE evidence_id = ? ORDER BY id ASC",
            (evidence_id,),
        )
        return [
            Annotation(
                annotation_id=int(row["id"]),
                evidence_id=row["evidence_id"],
                author=row["author"],
                text=row["text"],
                created_at=row["created_at"],
                prev_hash=row["prev_hash"],
                entry_hash=row["entry_hash"],
            )
            for row in rows
        ]

    def verify_annotations(self, evidence_id: str) -> bool:
        previous = "0" * 64
        for annotation in self.annotations(evidence_id):
            expected = sha256_bytes(
                canonical_json(
                    {
                        "prev_hash": previous,
                        "evidence_id": annotation.evidence_id,
                        "author": annotation.author,
                        "text": annotation.text,
                        "created_at": annotation.created_at,
                    }
                )
            )
            if annotation.prev_hash != previous or annotation.entry_hash != expected:
                return False
            previous = annotation.entry_hash
        return True

    def manifest(
        self,
        *,
        evidence_ids: Iterable[str] | None = None,
        engagement_id: str | None = None,
    ) -> dict[str, Any]:
        if evidence_ids is not None:
            records = [self.metadata(evidence_id) for evidence_id in evidence_ids]
        elif engagement_id is not None:
            records = self.list_evidence(engagement_id=engagement_id)
        else:
            records = self.list_evidence()
        records = sorted(records, key=lambda item: item.evidence_id)
        entries = []
        for record in records:
            entries.append(
                {
                    "evidence": record.to_dict(),
                    "annotations": [item.to_dict() for item in self.annotations(record.evidence_id)],
                }
            )
        manifest = {
            "schema_version": 1,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "evidence_count": len(entries),
            "entries": entries,
        }
        manifest["manifest_sha256"] = sha256_bytes(canonical_json(manifest))
        return manifest

    def sign_checkpoint(
        self,
        signer: EvidenceSigner,
        *,
        evidence_ids: Iterable[str] | None = None,
        engagement_id: str | None = None,
    ) -> EvidenceCheckpoint:
        manifest = self.manifest(evidence_ids=evidence_ids, engagement_id=engagement_id)
        payload = canonical_json(manifest)
        signature = signer.sign(payload)
        checkpoint = EvidenceCheckpoint(
            checkpoint_id=new_id("checkpoint"),
            engagement_id=engagement_id,
            manifest_sha256=manifest["manifest_sha256"],
            signature_b64=base64.b64encode(signature).decode("ascii"),
            algorithm=signer.algorithm,
            public_key=signer.public_key,
            created_at=datetime.now(timezone.utc).isoformat(),
        )
        self.db.execute(
            "INSERT INTO evidence_checkpoints (checkpoint_id, engagement_id, manifest_json, "
            "manifest_sha256, signature_b64, algorithm, public_key, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                checkpoint.checkpoint_id,
                checkpoint.engagement_id,
                canonical_json(manifest).decode("utf-8"),
                checkpoint.manifest_sha256,
                checkpoint.signature_b64,
                checkpoint.algorithm,
                checkpoint.public_key,
                checkpoint.created_at,
            ),
        )
        return checkpoint

    def verify_checkpoint(
        self, checkpoint_id: str, *, signer: EvidenceSigner
    ) -> bool:
        row = self.db.fetchone(
            "SELECT * FROM evidence_checkpoints WHERE checkpoint_id = ?", (checkpoint_id,)
        )
        if row is None:
            raise NotFoundError(f"checkpoint not found: {checkpoint_id}")
        manifest = json.loads(row["manifest_json"])
        actual_manifest_hash = sha256_bytes(canonical_json(_without_manifest_hash(manifest)))
        if actual_manifest_hash != row["manifest_sha256"]:
            return False
        data = canonical_json(manifest)
        signature = base64.b64decode(row["signature_b64"])
        if not verify_signature(
            algorithm=row["algorithm"],
            public_key=row["public_key"],
            data=data,
            signature=signature,
            signer=signer,
        ):
            return False
        for entry in manifest.get("entries", []):
            evidence = entry["evidence"]
            record = self.metadata(evidence["evidence_id"])
            if record.sha256 != evidence["sha256"]:
                return False
            if not record.tombstoned and record.content is not None:
                if sha256_bytes(record.content) != record.sha256:
                    return False
            if not self.verify_annotations(record.evidence_id):
                return False
        return True

    def purge(self, evidence_id: str, *, actor: str, reason: str) -> None:
        if not reason.strip():
            raise ValueError("a purge reason is required")
        self.metadata(evidence_id)
        self._log_access(evidence_id, actor, "purge", reason)
        self.db.execute(
            "UPDATE evidence SET content = NULL, tombstoned = 1 WHERE evidence_id = ?",
            (evidence_id,),
        )

    def list_evidence(
        self,
        *,
        engagement_id: str | None = None,
        state: FindingState | None = None,
        limit: int = 500,
    ) -> list[EvidenceRecord]:
        clauses: list[str] = []
        params: list[Any] = []
        if engagement_id is not None:
            clauses.append("engagement_id = ?")
            params.append(engagement_id)
        if state is not None:
            clauses.append("validation_state = ?")
            params.append(FindingState(state).value)
        sql = "SELECT * FROM evidence"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY created_at ASC LIMIT ?"
        params.append(max(1, min(int(limit), 5000)))
        rows = self.db.fetchall(sql, tuple(params))
        return [self._from_row(row) for row in rows]

    def access_history(self, evidence_id: str) -> list[dict[str, Any]]:
        rows = self.db.fetchall(
            "SELECT * FROM evidence_access WHERE evidence_id = ? ORDER BY id ASC",
            (evidence_id,),
        )
        return [
            {
                "id": row["id"],
                "evidence_id": row["evidence_id"],
                "actor": row["actor"],
                "action": row["action"],
                "purpose": row["purpose"],
                "created_at": row["created_at"],
            }
            for row in rows
        ]

    def _log_access(
        self, evidence_id: str, actor: str, action: str, purpose: str | None
    ) -> None:
        if not actor.strip():
            raise ValueError("an actor is required to access evidence")
        self.db.execute(
            "INSERT INTO evidence_access (evidence_id, actor, action, purpose, created_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (evidence_id, actor, action, purpose, datetime.now(timezone.utc).isoformat()),
        )

    @staticmethod
    def _from_row(row: sqlite3.Row) -> EvidenceRecord:
        return EvidenceRecord(
            evidence_id=row["evidence_id"],
            engagement_id=row["engagement_id"],
            mission_id=row["mission_id"],
            kind=row["kind"],
            source=row["source"],
            collection_method=row["collection_method"],
            collected_at=row["collected_at"],
            observed_at=row["observed_at"],
            sha256=row["sha256"],
            size=int(row["size"]),
            media_type=row["media_type"],
            content=row["content"],
            validation_state=FindingState(row["validation_state"]),
            confidence=float(row["confidence"]),
            agent_id=row["agent_id"],
            metadata=json.loads(row["metadata_json"]),
            tombstoned=bool(row["tombstoned"]),
        )


def _without_manifest_hash(manifest: Mapping[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in manifest.items() if key != "manifest_sha256"}
