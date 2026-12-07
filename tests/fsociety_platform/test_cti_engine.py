from __future__ import annotations

import pytest

from fsociety.intelligence.cti.models import (
    Ioc,
    IocType,
    Tlp,
    TlpPolicy,
    normalize_ioc,
)
from fsociety.intelligence.cti.repository import CtiRepository
from fsociety.intelligence.cti.stix import parse_stix_bundle


def test_ioc_normalization() -> None:
    assert normalize_ioc("hxxp://Evil[.]Example/path") == (
        IocType.URL,
        "http://evil.example/path",
    )
    assert normalize_ioc("Evil[.]Example") == (IocType.DOMAIN, "evil.example")
    assert normalize_ioc("185.220.101.1") == (IocType.IP, "185.220.101.1")
    assert normalize_ioc("A" * 64) == (IocType.HASH, "a" * 64)
    assert normalize_ioc("analyst@example.com") == (
        IocType.EMAIL,
        "analyst@example.com",
    )


def test_invalid_ioc_is_rejected() -> None:
    with pytest.raises(ValueError):
        normalize_ioc("not a domain with spaces")


def test_tlp_sharing_policy() -> None:
    assert TlpPolicy.can_share(Tlp.WHITE, Tlp.GREEN)
    assert not TlpPolicy.can_share(Tlp.RED, Tlp.AMBER)
    assert TlpPolicy.parse("TLP:AMBER_STRICT") is Tlp.AMBER_STRICT


def test_repository_is_tenant_scoped_and_tlp_filtered(tmp_path) -> None:
    repo = CtiRepository(tmp_path / "cti.db")
    public = Ioc.create("evil.example", source="feed", tlp=Tlp.WHITE)
    secret = Ioc.create("1.2.3.4", source="feed", tlp=Tlp.RED)
    repo.add(tenant_id="tenant-1", engagement_id="engagement-1", ioc=public)
    repo.add(tenant_id="tenant-1", engagement_id="engagement-1", ioc=secret)
    repo.add(
        tenant_id="tenant-2",
        engagement_id="engagement-2",
        ioc=Ioc.create("evil.example", source="feed", tlp=Tlp.WHITE),
    )
    visible = repo.list(
        tenant_id="tenant-1", engagement_id="engagement-1", clearance=Tlp.GREEN
    )
    assert [ioc.value for ioc in visible] == ["evil.example"]
    assert repo.count(tenant_id="tenant-1", engagement_id="engagement-1") == 2
    assert repo.find(
        tenant_id="tenant-2", engagement_id="engagement-2", value="evil.example"
    )
    assert repo.find(
        tenant_id="tenant-1",
        engagement_id="engagement-1",
        value="1.2.3.4",
        clearance=Tlp.GREEN,
    ) is None


def test_duplicate_ioc_is_idempotent(tmp_path) -> None:
    repo = CtiRepository(tmp_path / "cti.db")
    first = Ioc.create("evil.example", source="feed")
    second = Ioc.create("EVIL.EXAMPLE", source="feed")
    assert repo.add(tenant_id="t", engagement_id="e", ioc=first) is True
    assert repo.add(tenant_id="t", engagement_id="e", ioc=second) is False
    assert repo.count(tenant_id="t", engagement_id="e") == 1


def test_stix_bundle_parsing() -> None:
    bundle = {
        "type": "bundle",
        "objects": [
            {
                "type": "indicator",
                "pattern": "[domain-name:value = 'evil.example']",
                "confidence": 80,
                "labels": ["malicious-activity"],
                "created": "2026-01-01T00:00:00Z",
            },
            {
                "type": "indicator",
                "pattern": "[ipv4-addr:value = '185.220.101.1']",
            },
            {"type": "indicator", "pattern": "[file:hashes.'SHA-256' = 'abc']"},
            {"type": "malware", "name": "ignored"},
        ],
    }
    result = parse_stix_bundle(bundle, source="stix-test", tlp=Tlp.GREEN)
    assert len(result.iocs) == 2
    assert {ioc.ioc_type for ioc in result.iocs} == {IocType.DOMAIN, IocType.IP}
    assert any("unsupported" in error for error in result.errors)


def test_invalid_stix_bundle_is_rejected() -> None:
    result = parse_stix_bundle({"type": "not-a-bundle"})
    assert result.iocs == ()
    assert result.errors
