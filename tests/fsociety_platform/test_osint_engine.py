from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from fsociety.evidence.custody import EvidenceCustodian
from fsociety.infrastructure.persistence.evidence_store import EvidenceStore
from fsociety.intelligence.osint.adapters import (
    CertificateTransparencyAdapter,
    DnsAdapter,
    HttpMetadataAdapter,
)
from fsociety.intelligence.osint.engine import OsintEngine, OsintExecutionContext
from fsociety.intelligence.osint.models import (
    AdapterResult,
    Observation,
    SourceInfo,
    SourceQuality,
)
from fsociety.security.authorization.models import Operation
from fsociety.shared.errors import AuthorizationDenied

from .conftest import ENGAGEMENT, TENANT, issue


class FakeGateway:
    def __init__(self, responses):
        self.responses = responses
        self.calls = []

    async def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return self.responses[url]


class FakeAdapter:
    source = SourceInfo(
        name="fake", description="fake adapter", quality=SourceQuality.MEDIUM
    )

    def __init__(self, observations=(), error: str | None = None):
        self.observations = observations
        self.error = error

    async def collect(self, target, context):
        if self.error:
            return AdapterResult(source=self.source, errors=(self.error,))
        return AdapterResult(
            source=self.source,
            observations=tuple(self.observations),
            raw_content=b"raw",
        )


def context(engine, signing_key, clock, resolver, gateway=None):
    issue(
        engine,
        operations=(Operation.PASSIVE_OSINT, Operation.DNS_RESOLVE),
        targets=("example.com", "crt.sh"),
    )
    from fsociety.security.authorization.models import AuthorizationContext

    auth = AuthorizationContext.create(
        tenant_id=TENANT,
        engagement_id=ENGAGEMENT,
        principal_id="osint-test",
        operation=Operation.PASSIVE_OSINT,
        target="example.com",
    )
    return OsintExecutionContext(
        gateway=gateway or FakeGateway({}),
        authorization=engine,
        authorization_context=auth,
        resolver=resolver,
    )


@pytest.mark.asyncio
async def test_engine_collects_and_links_evidence(
    engine, signing_key, clock, resolver, tmp_path
) -> None:
    observations = (
        Observation(
            kind="subdomain",
            value="www.example.com",
            source="fake",
            quality=SourceQuality.MEDIUM,
            confidence=0.8,
            collected_at="2026-01-01T00:00:00+00:00",
        ),
    )
    custodian = EvidenceCustodian(EvidenceStore(tmp_path / "evidence.db"))
    osint = OsintEngine([FakeAdapter(observations)], evidence=custodian)
    report = await osint.collect(
        "example.com", context=context(engine, signing_key, clock, resolver)
    )
    assert len(report.observations) == 1
    assert report.observations[0].evidence_id
    assert custodian.store.verify(report.observations[0].evidence_id)
    assert report.errors == ()


@pytest.mark.asyncio
async def test_engine_reports_adapter_failure_without_inventing_data(
    engine, signing_key, clock, resolver
) -> None:
    osint = OsintEngine([FakeAdapter(error="source unavailable")])
    report = await osint.collect(
        "example.com", context=context(engine, signing_key, clock, resolver)
    )
    assert report.observations == ()
    assert report.errors == ("source unavailable",)


@pytest.mark.asyncio
async def test_engine_denies_out_of_scope_target(
    engine, signing_key, clock, resolver
) -> None:
    issue(engine, operations=(Operation.PASSIVE_OSINT,), targets=("example.com",))
    osint = OsintEngine([FakeAdapter()])
    ctx = context(engine, signing_key, clock, resolver)
    with pytest.raises(AuthorizationDenied):
        await osint.collect("evil.test", context=ctx)


@pytest.mark.asyncio
async def test_ct_adapter_filters_suffix_and_uses_gateway(engine, signing_key, clock, resolver) -> None:
    response = SimpleNamespace(
        status_code=200,
        content=json.dumps(
            [
                {"name_value": "www.example.com"},
                {"name_value": "*.api.example.com"},
                {"name_value": "evilexample.com"},
            ]
        ).encode(),
        headers={},
    )
    gateway = FakeGateway(
        {"https://crt.sh/?q=%25.example.com&output=json": response}
    )
    adapter = CertificateTransparencyAdapter()
    result = await adapter.collect(
        "example.com", context(engine, signing_key, clock, resolver, gateway)
    )
    assert [item.value for item in result.observations] == [
        "api.example.com",
        "www.example.com",
    ]
    assert gateway.calls[0][1]["operation"] is Operation.PASSIVE_OSINT


@pytest.mark.asyncio
async def test_http_metadata_adapter_filters_headers(engine, signing_key, clock, resolver) -> None:
    response = SimpleNamespace(
        status_code=200,
        content=b"<html></html>",
        headers={"Server": "nginx", "Set-Cookie": "secret=1", "X-Powered-By": "php"},
    )
    gateway = FakeGateway({"https://example.com/": response})
    adapter = HttpMetadataAdapter()
    result = await adapter.collect(
        "example.com", context(engine, signing_key, clock, resolver, gateway)
    )
    values = [item.value for item in result.observations]
    assert "Server: nginx" in values
    assert "X-Powered-By: php" in values
    assert all("secret" not in value for value in values)


@pytest.mark.asyncio
async def test_dns_adapter_requires_dns_operation(engine, signing_key, clock, resolver) -> None:
    from fsociety.security.authorization.models import AuthorizationContext

    issue(engine, operations=(Operation.PASSIVE_OSINT,), targets=("example.com",))
    auth = AuthorizationContext.create(
        tenant_id=TENANT,
        engagement_id=ENGAGEMENT,
        principal_id="osint-test",
        operation=Operation.PASSIVE_OSINT,
        target="example.com",
    )
    ctx = OsintExecutionContext(
        gateway=FakeGateway({}),
        authorization=engine,
        authorization_context=auth,
        resolver=resolver,
    )
    adapter = DnsAdapter(resolver)
    result = await adapter.collect("example.com", ctx)
    assert result.observations == ()
    assert result.errors
