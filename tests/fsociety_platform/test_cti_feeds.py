from __future__ import annotations

from types import SimpleNamespace

import pytest

from fsociety.intelligence.cti.misp import MispClient, parse_misp_attributes
from fsociety.intelligence.cti.models import IocType, Tlp
from fsociety.intelligence.cti.taxii import TaxiiClient
from fsociety.security.authorization.models import AuthorizationContext, Operation


def context() -> AuthorizationContext:
    return AuthorizationContext.create(
        tenant_id="t",
        engagement_id="e",
        principal_id="p",
        operation=Operation.PASSIVE_OSINT,
        target="feed.example",
    )


def test_misp_attribute_parsing() -> None:
    payload = {
        "response": {
            "Attribute": [
                {
                    "type": "domain",
                    "value": "evil.example",
                    "Tag": [{"name": "tlp:green"}],
                },
                {
                    "type": "ip-dst",
                    "value": "185.220.101.1",
                    "Tag": [{"name": "tlp:red"}],
                },
                {"type": "unsupported", "value": "x"},
            ]
        }
    }
    result = parse_misp_attributes(payload)
    assert {ioc.ioc_type for ioc in result.iocs} == {IocType.DOMAIN, IocType.IP}
    assert result.iocs[0].tlp is Tlp.GREEN
    assert any("unsupported" in error for error in result.errors)


@pytest.mark.asyncio
async def test_taxii_client_fetches_and_parses() -> None:
    class FakeGateway:
        def __init__(self):
            self.calls = []

        async def get(self, url, **kwargs):
            self.calls.append((url, kwargs))
            return SimpleNamespace(
                status_code=200,
                json=lambda: {
                    "objects": [
                        {
                            "type": "indicator",
                            "pattern": "[domain-name:value = 'evil.example']",
                        }
                    ]
                },
            )

    gateway = FakeGateway()
    result = await TaxiiClient(
        gateway, base_url="https://taxii.example/taxii2", context=context()
    ).fetch_collection("collection-1")
    assert result.iocs[0].value == "evil.example"
    assert gateway.calls[0][1]["operation"] is Operation.PASSIVE_OSINT


@pytest.mark.asyncio
async def test_misp_client_fetches_and_parses() -> None:
    class FakeGateway:
        async def post(self, url, **kwargs):
            return SimpleNamespace(
                status_code=200,
                json=lambda: {
                    "response": {
                        "Attribute": [{"type": "domain", "value": "evil.example"}]
                    }
                },
            )

    result = await MispClient(
        FakeGateway(), base_url="https://misp.example", context=context()
    ).fetch_events()
    assert result.iocs[0].value == "evil.example"
