from __future__ import annotations

from fsociety.assessment.attack_surface import AttackSurfaceService
from fsociety.intelligence.osint.models import Observation, SourceQuality


def observation(kind, value, **metadata):
    return Observation(
        kind=kind,
        value=value,
        source="test",
        quality=SourceQuality.HIGH,
        confidence=0.9,
        collected_at="2026-01-01T00:00:00+00:00",
        metadata=metadata,
    )


def test_ingest_builds_inventory_and_baseline(tmp_path) -> None:
    service = AttackSurfaceService(tmp_path / "surface.db")
    result = service.ingest(
        tenant_id="tenant-1",
        engagement_id="engagement-1",
        target="example.com",
        source="test",
        observations=(
            observation("subdomain", "www.example.com"),
            observation("ip_address", "93.184.216.34"),
            observation("http_header", "Server: nginx", header="server"),
            observation(
                "service",
                "ssh",
                port=22,
                protocol="tcp",
                service="ssh",
                version="OpenSSH 9.0",
            ),
        ),
    )
    assert len(result.assets) == 3
    assert all(change.change_type == "baseline" for change in result.changes)
    assert result.fingerprint
    assert service.history(tenant_id="tenant-1", engagement_id="engagement-1")


def test_second_ingest_detects_new_and_removed_subdomains(tmp_path) -> None:
    service = AttackSurfaceService(tmp_path / "surface.db")
    service.ingest(
        tenant_id="tenant-1",
        engagement_id="engagement-1",
        target="example.com",
        source="test",
        observations=(
            observation("subdomain", "www.example.com"),
            observation("subdomain", "api.example.com"),
        ),
    )
    second = service.ingest(
        tenant_id="tenant-1",
        engagement_id="engagement-1",
        target="example.com",
        source="test",
        observations=(observation("subdomain", "www.example.com"),),
    )
    types = {change.change_type for change in second.changes}
    assert "asset_removed" in types
    removed = [change for change in second.changes if change.change_type == "asset_removed"]
    assert removed[0].detail["value"] == "api.example.com"


def test_technology_change_is_detected(tmp_path) -> None:
    service = AttackSurfaceService(tmp_path / "surface.db")
    service.ingest(
        tenant_id="tenant-1",
        engagement_id="engagement-1",
        target="example.com",
        source="test",
        observations=(observation("http_header", "Server: nginx", header="server"),),
    )
    second = service.ingest(
        tenant_id="tenant-1",
        engagement_id="engagement-1",
        target="example.com",
        source="test",
        observations=(
            observation("http_header", "Server: nginx", header="server"),
            observation("http_header", "X-Powered-By: php", header="x-powered-by"),
        ),
    )
    assert any(change.change_type == "technology_added" for change in second.changes)


def test_tenants_are_isolated(tmp_path) -> None:
    service = AttackSurfaceService(tmp_path / "surface.db")
    service.ingest(
        tenant_id="tenant-1",
        engagement_id="engagement-1",
        target="example.com",
        source="test",
        observations=(),
    )
    service.ingest(
        tenant_id="tenant-2",
        engagement_id="engagement-2",
        target="other.example",
        source="test",
        observations=(),
    )
    first = service.list_assets(tenant_id="tenant-1", engagement_id="engagement-1")
    second = service.list_assets(tenant_id="tenant-2", engagement_id="engagement-2")
    assert {asset.value for asset in first} == {"example.com"}
    assert {asset.value for asset in second} == {"other.example"}
