from __future__ import annotations

from types import SimpleNamespace

import pytest

from fsociety.intelligence.vulnerability.nvd import NvdAdapter, parse_nvd_response
from fsociety.security.authorization.models import AuthorizationContext, Operation

NVD_FIXTURE = {
    "vulnerabilities": [
        {
            "cve": {
                "id": "CVE-2024-1234",
                "published": "2024-01-01T00:00:00.000",
                "descriptions": [
                    {"lang": "en", "value": "An issue in nginx."}
                ],
                "metrics": {
                    "cvssMetricV31": [
                        {"cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH"}}
                    ]
                },
                "configurations": [
                    {
                        "nodes": [
                            {
                                "cpeMatch": [
                                    {
                                        "criteria": "cpe:2.3:a:f5:nginx:1.25.0:*:*:*:*:*:*:*",
                                        "vulnerable": True,
                                    }
                                ]
                            }
                        ]
                    }
                ],
                "references": [{"url": "https://example.com/advisory"}],
            }
        }
    ]
}


def test_parse_nvd_response() -> None:
    records = parse_nvd_response(NVD_FIXTURE)
    assert len(records) == 1
    record = records[0]
    assert record.cve_id == "CVE-2024-1234"
    assert record.cvss_score == 7.5
    assert record.severity == "high"
    assert record.cpe_matches[0].product() == "nginx"
    assert record.references == ("https://example.com/advisory",)


@pytest.mark.asyncio
async def test_nvd_adapter_uses_gateway_operation() -> None:
    class FakeGateway:
        def __init__(self):
            self.calls = []

        async def get(self, url, **kwargs):
            self.calls.append((url, kwargs))
            return SimpleNamespace(
                status_code=200,
                content=b"{}",
                json=lambda: NVD_FIXTURE,
            )

    gateway = FakeGateway()
    context = AuthorizationContext.create(
        tenant_id="t",
        engagement_id="e",
        principal_id="p",
        operation=Operation.PASSIVE_OSINT,
        target="services.nvd.nist.gov",
    )
    result = await NvdAdapter(gateway).fetch(keyword="nginx 1.25.0", context=context)
    assert result.records[0].cve_id == "CVE-2024-1234"
    assert gateway.calls[0][1]["operation"] is Operation.PASSIVE_OSINT
