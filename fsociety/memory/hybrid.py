"""Hybrid memory: SQLite FTS5 lexical retrieval plus deterministic embeddings.

The store is local-first, tenant/engagement isolated and does not require a
network embedding provider.  A vector backend can be added behind the same
query contract; the deterministic hashing embedding is always available as a
fallback.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Iterable

from fsociety.infrastructure.persistence.sqlite import SqliteDatabase
from fsociety.shared.ids import new_id

_WORD_RE = re.compile(r"\w+", re.UNICODE)


class MemoryNamespace(str, Enum):
    MISSION = "mission"
    ENGAGEMENT = "engagement"
    INTELLIGENCE = "intelligence"
    KNOWLEDGE = "knowledge"
    AGENT = "agent"


@dataclass(frozen=True, slots=True)
class MemoryRecord:
    memory_id: str
    tenant_id: str
    engagement_id: str
    namespace: MemoryNamespace
    kind: str
    text: str
    metadata: dict[str, Any]
    created_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "memory_id": self.memory_id,
            "tenant_id": self.tenant_id,
            "engagement_id": self.engagement_id,
            "namespace": self.namespace.value,
            "kind": self.kind,
            "text": self.text,
            "metadata": self.metadata,
            "created_at": self.created_at,
        }


@dataclass(frozen=True, slots=True)
class MemoryHit:
    record: MemoryRecord
    lexical_score: float
    vector_score: float
    score: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "record": self.record.to_dict(),
            "lexical_score": round(self.lexical_score, 6),
            "vector_score": round(self.vector_score, 6),
            "score": round(self.score, 6),
        }


_SCHEMA = """
CREATE TABLE IF NOT EXISTS memory (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    engagement_id TEXT NOT NULL,
    namespace TEXT NOT NULL,
    kind TEXT NOT NULL,
    text TEXT NOT NULL,
    metadata_json TEXT NOT NULL,
    embedding_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_memory_scope ON memory(tenant_id, engagement_id, namespace);
CREATE VIRTUAL TABLE IF NOT EXISTS memory_fts USING fts5(
    text, content='memory', content_rowid='rowid'
);
CREATE TRIGGER IF NOT EXISTS memory_ai AFTER INSERT ON memory BEGIN
    INSERT INTO memory_fts(rowid, text) VALUES (new.rowid, new.text);
END;
CREATE TRIGGER IF NOT EXISTS memory_ad AFTER DELETE ON memory BEGIN
    INSERT INTO memory_fts(memory_fts, rowid, text) VALUES ('delete', old.rowid, old.text);
END;
CREATE TRIGGER IF NOT EXISTS memory_au AFTER UPDATE ON memory BEGIN
    INSERT INTO memory_fts(memory_fts, rowid, text) VALUES ('delete', old.rowid, old.text);
    INSERT INTO memory_fts(rowid, text) VALUES (new.rowid, new.text);
END;
"""


class HybridMemoryStore:
    def __init__(
        self,
        path: str | SqliteDatabase,
        *,
        dimensions: int = 512,
        max_text_length: int = 100_000,
    ) -> None:
        if dimensions < 8:
            raise ValueError("dimensions must be >= 8")
        self.db = path if isinstance(path, SqliteDatabase) else SqliteDatabase(path)
        self.dimensions = dimensions
        self.max_text_length = max_text_length
        self.db.executescript(_SCHEMA)

    def add(
        self,
        *,
        tenant_id: str,
        engagement_id: str,
        namespace: MemoryNamespace | str,
        kind: str,
        text: str,
        metadata: dict[str, Any] | None = None,
    ) -> MemoryRecord:
        if not tenant_id.strip() or not engagement_id.strip():
            raise ValueError("tenant_id and engagement_id are required")
        if not text.strip() or len(text) > self.max_text_length:
            raise ValueError("memory text is empty or too large")
        record = MemoryRecord(
            memory_id=new_id("memory"),
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            namespace=MemoryNamespace(namespace),
            kind=kind,
            text=text,
            metadata=dict(metadata or {}),
            created_at=datetime.now(timezone.utc).isoformat(),
        )
        self.db.execute(
            "INSERT INTO memory (id, tenant_id, engagement_id, namespace, kind, text, "
            "metadata_json, embedding_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                record.memory_id,
                record.tenant_id,
                record.engagement_id,
                record.namespace.value,
                record.kind,
                record.text,
                json.dumps(record.metadata, ensure_ascii=False),
                json.dumps(self._embed(record.text), sort_keys=True),
                record.created_at,
            ),
        )
        return record

    def search(
        self,
        query: str,
        *,
        tenant_id: str,
        engagement_id: str,
        namespaces: Iterable[MemoryNamespace | str] | None = None,
        top_k: int = 5,
        lexical_weight: float = 0.5,
    ) -> list[MemoryHit]:
        if not 0.0 <= lexical_weight <= 1.0:
            raise ValueError("lexical_weight must be between 0 and 1")
        top_k = max(1, min(int(top_k), 100))
        selected = tuple(MemoryNamespace(item) for item in (namespaces or MemoryNamespace))
        namespace_values = [item.value for item in selected]
        placeholders = ",".join("?" for _ in namespace_values)
        rows = self.db.fetchall(
            f"SELECT * FROM memory WHERE tenant_id = ? AND engagement_id = ? "
            f"AND namespace IN ({placeholders}) ORDER BY created_at DESC LIMIT 5000",
            (tenant_id, engagement_id, *namespace_values),
        )
        records = {row["id"]: self._from_row(row) for row in rows}
        if not records:
            return []

        lexical: dict[str, float] = {}
        terms = _WORD_RE.findall(query.lower())
        if terms:
            match_query = " OR ".join(f'"{term}"' for term in terms)
            try:
                fts_rows = self.db.fetchall(
                    "SELECT m.id AS id FROM memory_fts JOIN memory m ON m.rowid = memory_fts.rowid "
                    "WHERE memory_fts MATCH ? AND m.tenant_id = ? AND m.engagement_id = ? "
                    f"AND m.namespace IN ({placeholders}) "
                    "ORDER BY bm25(memory_fts) LIMIT 500",
                    (match_query, tenant_id, engagement_id, *namespace_values),
                )
            except sqlite3.OperationalError:
                fts_rows = []
            for position, row in enumerate(fts_rows):
                lexical[row["id"]] = 1.0 / (position + 1.0)

        query_vector = _embed_text(query, self.dimensions)
        hits: list[MemoryHit] = []
        for memory_id, record in records.items():
            vector_score = _cosine(query_vector, _embed_text(record.text, self.dimensions))
            lexical_score = lexical.get(memory_id, 0.0)
            score = lexical_weight * lexical_score + (1.0 - lexical_weight) * vector_score
            if score > 0:
                hits.append(
                    MemoryHit(
                        record=record,
                        lexical_score=lexical_score,
                        vector_score=vector_score,
                        score=score,
                    )
                )
        hits.sort(key=lambda hit: (-hit.score, -hit.vector_score, hit.record.memory_id))
        return hits[:top_k]

    def delete(self, memory_id: str, *, tenant_id: str, engagement_id: str) -> bool:
        row = self.db.fetchone(
            "SELECT id FROM memory WHERE id = ? AND tenant_id = ? AND engagement_id = ?",
            (memory_id, tenant_id, engagement_id),
        )
        if row is None:
            return False
        self.db.execute("DELETE FROM memory WHERE id = ?", (memory_id,))
        return True

    def count(self, *, tenant_id: str, engagement_id: str) -> int:
        row = self.db.fetchone(
            "SELECT COUNT(*) AS total FROM memory WHERE tenant_id = ? AND engagement_id = ?",
            (tenant_id, engagement_id),
        )
        return int(row["total"]) if row else 0

    @staticmethod
    def _from_row(row: sqlite3.Row) -> MemoryRecord:
        return MemoryRecord(
            memory_id=row["id"],
            tenant_id=row["tenant_id"],
            engagement_id=row["engagement_id"],
            namespace=MemoryNamespace(row["namespace"]),
            kind=row["kind"],
            text=row["text"],
            metadata=json.loads(row["metadata_json"]),
            created_at=row["created_at"],
        )

    def _embed(self, text: str) -> dict[str, float]:
        return _embed_text(text, self.dimensions)


def _embed_text(text: str, dimensions: int) -> dict[str, float]:
    vector: dict[str, float] = {}
    for token in _WORD_RE.findall(text.lower()):
        digest = hashlib.blake2b(token.encode("utf-8"), digest_size=8).digest()
        index = str(int.from_bytes(digest[:4], "big") % dimensions)
        sign = 1.0 if digest[4] & 1 else -1.0
        vector[index] = vector.get(index, 0.0) + sign
    norm = math.sqrt(sum(value * value for value in vector.values()))
    if norm == 0.0:
        return {}
    return {key: value / norm for key, value in vector.items()}


def _cosine(left: dict[str, float], right: dict[str, float]) -> float:
    if not left or not right:
        return 0.0
    if len(left) > len(right):
        left, right = right, left
    return sum(value * right.get(key, 0.0) for key, value in left.items())


__all__ = [
    "HybridMemoryStore",
    "MemoryHit",
    "MemoryNamespace",
    "MemoryRecord",
]
