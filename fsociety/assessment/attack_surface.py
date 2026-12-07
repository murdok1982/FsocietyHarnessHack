"""Authorized attack-surface inventory with deterministic change detection.

The service ingests observations produced by OSINT/assessment engines.  It
maintains assets, services and technologies, and compares a snapshot against
the previous one to produce an evidence-friendly change set.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Iterable

from fsociety.infrastructure.persistence.sqlite import SqliteDatabase
from fsociety.intelligence.osint.models import Observation
from fsociety.shared.canonical import canonical_json, sha256_bytes
from fsociety.shared.ids import new_id

_SCHEMA = """
CREATE TABLE IF NOT EXISTS assets (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    engagement_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    metadata_json TEXT NOT NULL,
    UNIQUE(tenant_id, engagement_id, kind, value)
);
CREATE TABLE IF NOT EXISTS services (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    port INTEGER NOT NULL,
    protocol TEXT NOT NULL,
    service TEXT NOT NULL,
    version TEXT,
    UNIQUE(asset_id, port, protocol)
);
CREATE TABLE IF NOT EXISTS technologies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    version TEXT,
    UNIQUE(asset_id, name, version)
);
CREATE TABLE IF NOT EXISTS snapshots (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    engagement_id TEXT NOT NULL,
    taken_at TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    manifest_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS changes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    snapshot_id TEXT NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE,
    change_type TEXT NOT NULL,
    asset_id TEXT,
    detail_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_assets_scope ON assets(tenant_id, engagement_id);
CREATE INDEX IF NOT EXISTS idx_changes_snapshot ON changes(snapshot_id, id);
"""


@dataclass(frozen=True, slots=True)
class Asset:
    asset_id: str
    tenant_id: str
    engagement_id: str
    kind: str
    value: str
    first_seen: str
    last_seen: str
    metadata: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "asset_id": self.asset_id,
            "tenant_id": self.tenant_id,
            "engagement_id": self.engagement_id,
            "kind": self.kind,
            "value": self.value,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "metadata": self.metadata,
        }


@dataclass(frozen=True, slots=True)
class AssetChange:
    change_type: str
    asset_id: str | None
    detail: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "change_type": self.change_type,
            "asset_id": self.asset_id,
            "detail": self.detail,
        }


@dataclass(frozen=True, slots=True)
class ChangeSet:
    snapshot_id: str
    fingerprint: str
    assets: tuple[Asset, ...]
    changes: tuple[AssetChange, ...]
    taken_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "snapshot_id": self.snapshot_id,
            "fingerprint": self.fingerprint,
            "assets": [asset.to_dict() for asset in self.assets],
            "changes": [change.to_dict() for change in self.changes],
            "taken_at": self.taken_at,
        }


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class AttackSurfaceService:
    def __init__(self, path: str | SqliteDatabase) -> None:
        self.db = path if isinstance(path, SqliteDatabase) else SqliteDatabase(path)
        self.db.executescript(_SCHEMA)

    def ingest(
        self,
        *,
        tenant_id: str,
        engagement_id: str,
        target: str,
        observations: Iterable[Observation],
        source: str,
    ) -> ChangeSet:
        if not tenant_id.strip() or not engagement_id.strip() or not target.strip():
            raise ValueError("tenant_id, engagement_id and target are required")
        observations = tuple(observations)
        now = _now()
        touched: set[str] = set()
        with self.db.transaction() as connection:
            root = self._upsert_asset(
                connection,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                kind="domain",
                value=target,
                metadata={"source": source},
                now=now,
            )
            touched.add(root["asset_id"])
            for observation in observations:
                asset = self._asset_for_observation(
                    connection,
                    observation,
                    tenant_id=tenant_id,
                    engagement_id=engagement_id,
                    root=root,
                    source=source,
                    now=now,
                )
                touched.add(asset["asset_id"])
                if observation.kind == "http_header":
                    self._upsert_technology(connection, asset["asset_id"], observation)
                if observation.kind == "service":
                    self._upsert_service(connection, asset["asset_id"], observation)

            assets = self._list_assets(connection, tenant_id, engagement_id)
            current = self._manifest(
                connection, tenant_id, engagement_id, asset_ids=touched
            )
            fingerprint = sha256_bytes(canonical_json(current))
            previous = self._last_snapshot(connection, tenant_id, engagement_id)
            changes = self._diff(previous, current, assets)
            snapshot_id = new_id("snapshot")
            connection.execute(
                "INSERT INTO snapshots (id, tenant_id, engagement_id, taken_at, "
                "fingerprint, manifest_json) VALUES (?, ?, ?, ?, ?, ?)",
                (
                    snapshot_id,
                    tenant_id,
                    engagement_id,
                    now,
                    fingerprint,
                    canonical_json(current).decode("utf-8"),
                ),
            )
            for change in changes:
                connection.execute(
                    "INSERT INTO changes (snapshot_id, change_type, asset_id, detail_json, "
                    "created_at) VALUES (?, ?, ?, ?, ?)",
                    (
                        snapshot_id,
                        change.change_type,
                        change.asset_id,
                        canonical_json(change.detail).decode("utf-8"),
                        now,
                    ),
                )
        return ChangeSet(
            snapshot_id=snapshot_id,
            fingerprint=fingerprint,
            assets=tuple(assets),
            changes=tuple(changes),
            taken_at=now,
        )

    def list_assets(self, *, tenant_id: str, engagement_id: str) -> list[Asset]:
        rows = self.db.fetchall(
            "SELECT * FROM assets WHERE tenant_id = ? AND engagement_id = ? "
            "ORDER BY kind, value",
            (tenant_id, engagement_id),
        )
        return [self._asset_from_row(row) for row in rows]

    def history(self, *, tenant_id: str, engagement_id: str, limit: int = 100) -> list[dict[str, Any]]:
        rows = self.db.fetchall(
            "SELECT id, taken_at, fingerprint FROM snapshots WHERE tenant_id = ? "
            "AND engagement_id = ? ORDER BY taken_at DESC LIMIT ?",
            (tenant_id, engagement_id, max(1, min(int(limit), 1000))),
        )
        return [
            {"snapshot_id": row["id"], "taken_at": row["taken_at"], "fingerprint": row["fingerprint"]}
            for row in rows
        ]

    def changes(self, snapshot_id: str) -> list[AssetChange]:
        rows = self.db.fetchall(
            "SELECT * FROM changes WHERE snapshot_id = ? ORDER BY id ASC", (snapshot_id,)
        )
        return [
            AssetChange(
                change_type=row["change_type"],
                asset_id=row["asset_id"],
                detail=json.loads(row["detail_json"]),
            )
            for row in rows
        ]

    def _asset_for_observation(
        self,
        connection: sqlite3.Connection,
        observation: Observation,
        *,
        tenant_id: str,
        engagement_id: str,
        root: dict[str, Any],
        source: str,
        now: str,
    ) -> dict[str, Any]:
        kind = {
            "subdomain": "domain",
            "ip_address": "ip",
            "service": "service",
            "http_header": "technology",
        }.get(observation.kind)
        if kind is None:
            return root
        if kind == "domain":
            return self._upsert_asset(
                connection,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                kind="domain",
                value=observation.value,
                metadata={"source": observation.source, "quality": observation.quality.value},
                now=now,
            )
        if kind == "ip":
            return self._upsert_asset(
                connection,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                kind="ip",
                value=observation.value,
                metadata={"source": observation.source},
                now=now,
            )
        return root

    def _upsert_asset(
        self,
        connection: sqlite3.Connection,
        *,
        tenant_id: str,
        engagement_id: str,
        kind: str,
        value: str,
        metadata: dict[str, Any],
        now: str,
    ) -> dict[str, Any]:
        row = connection.execute(
            "SELECT * FROM assets WHERE tenant_id = ? AND engagement_id = ? "
            "AND kind = ? AND value = ?",
            (tenant_id, engagement_id, kind, value),
        ).fetchone()
        if row is None:
            asset_id = new_id("asset")
            merged = dict(metadata)
            connection.execute(
                "INSERT INTO assets (id, tenant_id, engagement_id, kind, value, first_seen, "
                "last_seen, metadata_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    asset_id,
                    tenant_id,
                    engagement_id,
                    kind,
                    value,
                    now,
                    now,
                    canonical_json(merged).decode("utf-8"),
                ),
            )
            return {"asset_id": asset_id, "kind": kind, "value": value}
        merged = json.loads(row["metadata_json"])
        merged.update(metadata)
        connection.execute(
            "UPDATE assets SET last_seen = ?, metadata_json = ? WHERE id = ?",
            (now, canonical_json(merged).decode("utf-8"), row["id"]),
        )
        return {"asset_id": row["id"], "kind": kind, "value": value}

    @staticmethod
    def _upsert_technology(
        connection: sqlite3.Connection, asset_id: str, observation: Observation
    ) -> None:
        header = str(observation.metadata.get("header", "")).lower()
        if header not in {"server", "x-powered-by"}:
            return
        name = observation.value.split(":", 1)[-1].strip()
        if not name:
            return
        connection.execute(
            "INSERT OR IGNORE INTO technologies (asset_id, name, version) VALUES (?, ?, ?)",
            (asset_id, name, None),
        )

    @staticmethod
    def _upsert_service(
        connection: sqlite3.Connection, asset_id: str, observation: Observation
    ) -> None:
        port = observation.metadata.get("port")
        protocol = str(observation.metadata.get("protocol", "tcp"))
        service = str(observation.metadata.get("service", observation.value))
        version = observation.metadata.get("version")
        if not isinstance(port, int) or not 1 <= port <= 65535:
            return
        connection.execute(
            "INSERT INTO services (asset_id, port, protocol, service, version) "
            "VALUES (?, ?, ?, ?, ?) ON CONFLICT(asset_id, port, protocol) DO UPDATE SET "
            "service = excluded.service, version = excluded.version",
            (asset_id, port, protocol, service, version),
        )

    @staticmethod
    def _list_assets(
        connection: sqlite3.Connection, tenant_id: str, engagement_id: str
    ) -> list[Asset]:
        rows = connection.execute(
            "SELECT * FROM assets WHERE tenant_id = ? AND engagement_id = ? "
            "ORDER BY kind, value",
            (tenant_id, engagement_id),
        ).fetchall()
        return [
            Asset(
                asset_id=row["id"],
                tenant_id=row["tenant_id"],
                engagement_id=row["engagement_id"],
                kind=row["kind"],
                value=row["value"],
                first_seen=row["first_seen"],
                last_seen=row["last_seen"],
                metadata=json.loads(row["metadata_json"]),
            )
            for row in rows
        ]

    @staticmethod
    def _manifest(
        connection: sqlite3.Connection,
        tenant_id: str,
        engagement_id: str,
        *,
        asset_ids: set[str] | None = None,
    ) -> dict[str, Any]:
        assets = connection.execute(
            "SELECT id, kind, value FROM assets WHERE tenant_id = ? AND engagement_id = ? "
            "ORDER BY kind, value",
            (tenant_id, engagement_id),
        ).fetchall()
        if asset_ids is not None:
            assets = [row for row in assets if row["id"] in asset_ids]
        asset_ids = [row["id"] for row in assets]
        technologies: list[dict[str, Any]] = []
        services: list[dict[str, Any]] = []
        if asset_ids:
            placeholders = ",".join("?" for _ in asset_ids)
            for row in connection.execute(
                f"SELECT asset_id, name, version FROM technologies WHERE asset_id IN ({placeholders}) "
                "ORDER BY asset_id, name, version",
                asset_ids,
            ):
                technologies.append(dict(row))
            for row in connection.execute(
                f"SELECT asset_id, port, protocol, service, version FROM services "
                f"WHERE asset_id IN ({placeholders}) ORDER BY asset_id, port, protocol",
                asset_ids,
            ):
                services.append(dict(row))
        return {
            "assets": [{"id": row["id"], "kind": row["kind"], "value": row["value"]} for row in assets],
            "technologies": technologies,
            "services": services,
        }

    @staticmethod
    def _last_snapshot(
        connection: sqlite3.Connection, tenant_id: str, engagement_id: str
    ) -> dict[str, Any] | None:
        row = connection.execute(
            "SELECT manifest_json FROM snapshots WHERE tenant_id = ? AND engagement_id = ? "
            "ORDER BY taken_at DESC LIMIT 1",
            (tenant_id, engagement_id),
        ).fetchone()
        return json.loads(row["manifest_json"]) if row else None

    @staticmethod
    def _diff(
        previous: dict[str, Any] | None,
        current: dict[str, Any],
        assets: list[Asset],
    ) -> list[AssetChange]:
        if previous is None:
            return [
                AssetChange("baseline", asset.asset_id, {"kind": asset.kind, "value": asset.value})
                for asset in assets
            ]
        changes: list[AssetChange] = []
        previous_assets = {item["id"]: item for item in previous.get("assets", [])}
        current_assets = {item["id"]: item for item in current.get("assets", [])}
        for asset_id, item in current_assets.items():
            if asset_id not in previous_assets:
                changes.append(AssetChange("asset_added", asset_id, item))
        for asset_id, item in previous_assets.items():
            if asset_id not in current_assets:
                changes.append(AssetChange("asset_removed", asset_id, item))
        previous_tech = {(item["asset_id"], item["name"]) for item in previous.get("technologies", [])}
        current_tech = {(item["asset_id"], item["name"]) for item in current.get("technologies", [])}
        for asset_id, name in sorted(current_tech - previous_tech):
            changes.append(
                AssetChange("technology_added", asset_id, {"name": name})
            )
        for asset_id, name in sorted(previous_tech - current_tech):
            changes.append(
                AssetChange("technology_removed", asset_id, {"name": name})
            )
        return changes

    @staticmethod
    def _asset_from_row(row: sqlite3.Row) -> Asset:
        return Asset(
            asset_id=row["id"],
            tenant_id=row["tenant_id"],
            engagement_id=row["engagement_id"],
            kind=row["kind"],
            value=row["value"],
            first_seen=row["first_seen"],
            last_seen=row["last_seen"],
            metadata=json.loads(row["metadata_json"]),
        )
