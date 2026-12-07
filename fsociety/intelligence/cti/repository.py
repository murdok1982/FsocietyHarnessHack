"""Durable CTI IOC repository with tenant/TLP filtering."""

from __future__ import annotations

import json
import sqlite3
from typing import Any, Iterable

from fsociety.infrastructure.persistence.sqlite import SqliteDatabase
from fsociety.intelligence.cti.models import Ioc, IocType, Tlp, TlpPolicy

_SCHEMA = """
CREATE TABLE IF NOT EXISTS cti_iocs (
    ioc_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    engagement_id TEXT NOT NULL,
    value TEXT NOT NULL,
    ioc_type TEXT NOT NULL,
    source TEXT NOT NULL,
    confidence REAL NOT NULL,
    tlp TEXT NOT NULL,
    tags_json TEXT NOT NULL,
    evidence_json TEXT NOT NULL,
    first_seen TEXT,
    created_at TEXT NOT NULL,
    UNIQUE(tenant_id, engagement_id, ioc_type, value, source)
);
CREATE INDEX IF NOT EXISTS idx_cti_lookup ON cti_iocs(tenant_id, engagement_id, ioc_type, value);
"""


class CtiRepository:
    def __init__(self, path: str | SqliteDatabase) -> None:
        self.db = path if isinstance(path, SqliteDatabase) else SqliteDatabase(path)
        self.db.executescript(_SCHEMA)

    def add(self, *, tenant_id: str, engagement_id: str, ioc: Ioc) -> bool:
        if not tenant_id.strip() or not engagement_id.strip():
            raise ValueError("tenant_id and engagement_id are required")
        cursor = None
        with self.db.transaction() as connection:
            cursor = connection.execute(
                "INSERT OR IGNORE INTO cti_iocs (ioc_id, tenant_id, engagement_id, value, "
                "ioc_type, source, confidence, tlp, tags_json, evidence_json, first_seen, "
                "created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now'))",
                (
                    ioc.ioc_id,
                    tenant_id,
                    engagement_id,
                    ioc.value,
                    ioc.ioc_type.value,
                    ioc.source,
                    float(ioc.confidence),
                    ioc.tlp.value,
                    json.dumps(list(ioc.tags)),
                    json.dumps(list(ioc.evidence_ids)),
                    ioc.first_seen,
                ),
            )
        return cursor is not None and cursor.rowcount > 0

    def add_many(
        self, *, tenant_id: str, engagement_id: str, iocs: Iterable[Ioc]
    ) -> int:
        return sum(
            1
            for ioc in iocs
            if self.add(tenant_id=tenant_id, engagement_id=engagement_id, ioc=ioc)
        )

    def list(
        self,
        *,
        tenant_id: str,
        engagement_id: str,
        ioc_type: IocType | str | None = None,
        clearance: Tlp | str = Tlp.RED,
        limit: int = 500,
    ) -> list[Ioc]:
        clauses = ["tenant_id = ?", "engagement_id = ?"]
        params: list[Any] = [tenant_id, engagement_id]
        if ioc_type is not None:
            clauses.append("ioc_type = ?")
            params.append(IocType(ioc_type).value)
        params.append(max(1, min(int(limit), 5000)))
        rows = self.db.fetchall(
            "SELECT * FROM cti_iocs WHERE " + " AND ".join(clauses) + " ORDER BY first_seen DESC LIMIT ?",
            tuple(params),
        )
        clearance_tlp = TlpPolicy.parse(clearance) if isinstance(clearance, str) else clearance
        iocs = [self._from_row(row) for row in rows]
        return [
            ioc for ioc in iocs if TlpPolicy.can_share(ioc.tlp, clearance_tlp)
        ]

    def find(
        self,
        *,
        tenant_id: str,
        engagement_id: str,
        value: str,
        ioc_type: IocType | str | None = None,
        clearance: Tlp | str = Tlp.RED,
    ) -> Ioc | None:
        results = self.list(
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            ioc_type=ioc_type,
            clearance=clearance,
            limit=5000,
        )
        for ioc in results:
            if ioc.value == value:
                return ioc
        return None

    def count(self, *, tenant_id: str, engagement_id: str) -> int:
        row = self.db.fetchone(
            "SELECT COUNT(*) AS total FROM cti_iocs WHERE tenant_id = ? AND engagement_id = ?",
            (tenant_id, engagement_id),
        )
        return int(row["total"]) if row else 0

    @staticmethod
    def _from_row(row: sqlite3.Row) -> Ioc:
        return Ioc(
            ioc_id=row["ioc_id"],
            value=row["value"],
            ioc_type=IocType(row["ioc_type"]),
            source=row["source"],
            confidence=float(row["confidence"]),
            tlp=Tlp(row["tlp"]),
            tags=tuple(json.loads(row["tags_json"])),
            evidence_ids=tuple(json.loads(row["evidence_json"])),
            first_seen=row["first_seen"],
        )
