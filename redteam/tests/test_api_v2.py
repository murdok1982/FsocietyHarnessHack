from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from fsociety.api.platform import build_platform_services
from fsociety.config import Environment, PlatformSettings
from fsociety.infrastructure.persistence.event_store import EventEnvelope
from fsociety.intelligence.osint.engine import OsintEngine
from fsociety.intelligence.osint.models import AdapterResult, Observation, SourceInfo, SourceQuality
from fsociety.security.authorization.models import Operation
from redteam.api.app import create_app
from redteam.api.settings import Settings
from redteam.core.guardrails import sign_scope_file

SECRET = "api-v2-authorization-secret-32-bytes!"
ADMIN_KEY = "rt_admin_v2test"


def _scope(tmp_path: Path) -> Path:
    path = tmp_path / "scope.yaml"
    path.write_text(
        yaml.safe_dump(
            {
                "engagement": "v2",
                "authorized_until": "2030-12-31",
                "targets": ["example.com"],
                "signature": "",
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    sign_scope_file(path, "api-v2-scope-secret")
    return path


def _settings(tmp_path: Path) -> Settings:
    return Settings(
        db_path=tmp_path / "api.db",
        scope_path=_scope(tmp_path),
        scope_secret_env="REDTEAM_SCOPE_SECRET",
        require_signed_scope=True,
        admin_username="admin",
        admin_api_key=ADMIN_KEY,
        rate_limit_capacity=1000,
        rate_limit_refill=1000.0,
        max_concurrent_missions=1,
        mission_timeout=5.0,
        report_dir=tmp_path / "reports",
        memory_path=tmp_path / "memory.json",
        api_docs=False,
    )


class _FakeOsintAdapter:
    source = SourceInfo(name="fake", description="fake", quality=SourceQuality.HIGH)

    async def collect(self, target, context):
        return AdapterResult(
            source=self.source,
            observations=(
                Observation(
                    kind="subdomain",
                    value="www.example.com",
                    source="fake",
                    quality=SourceQuality.HIGH,
                    confidence=0.9,
                    collected_at=datetime.now(timezone.utc).isoformat(),
                ),
            ),
        )


def _platform(tmp_path: Path):
    settings = PlatformSettings(
        environment=Environment.TEST,
        data_dir=tmp_path / "platform",
        event_db_path=tmp_path / "platform" / "events.db",
        evidence_db_path=tmp_path / "platform" / "evidence.db",
        audit_db_path=tmp_path / "platform" / "audit.db",
        evidence_key_path=tmp_path / "platform" / "evidence.key",
        authorization_secret=SECRET,
        allow_private_targets=True,
    )
    return build_platform_services(settings)


@pytest.fixture(autouse=True)
def _scope_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("REDTEAM_SCOPE_SECRET", "api-v2-scope-secret")


def test_v2_tenant_engagements_events_and_evidence(tmp_path: Path) -> None:
    platform = _platform(tmp_path)
    app = create_app(_settings(tmp_path), platform=platform)
    admin = {"Authorization": f"Bearer {ADMIN_KEY}"}
    with TestClient(app) as client:
        assert client.get("/api/v2/health", headers=admin).status_code == 200
        created = client.post(
            "/api/v2/engagements",
            headers=admin,
            json={
                "engagement_id": "eng-1",
                "targets": ["example.com"],
                "operations": [
                    Operation.PASSIVE_OSINT.value,
                    Operation.HTTP_REQUEST.value,
                    Operation.EVIDENCE_READ.value,
                    Operation.REPORT_GENERATE.value,
                    Operation.SIMULATION_RUN.value,
                ],
                "hours": 1,
                "allowed_ports": [443],
            },
        )
        assert created.status_code == 201, created.text
        assert created.json()["engagement_id"] == "eng-1"
        assert created.json()["tenant_id"] == "default"
        assert created.json()["signature"]

        listed = client.get("/api/v2/engagements", headers=admin)
        assert listed.status_code == 200
        assert listed.json()[0]["engagement_id"] == "eng-1"

        platform.event_store.append(
            EventEnvelope(
                event_id="evt-v2-1",
                correlation_id="corr-v2",
                engagement_id="eng-1",
                event_type="osint.subdomain.found",
                source="test",
                payload={"value": "www.example.com"},
                timestamp_utc=datetime.now(timezone.utc),
            )
        )
        events = client.get(
            "/api/v2/engagements/eng-1/events", headers=admin
        )
        assert events.status_code == 200, events.text
        assert events.json()[0]["event_id"] == "evt-v2-1"

        evidence = platform.evidence_store.add_evidence(
            engagement_id="eng-1",
            kind="http_response",
            source="https://example.com",
            collection_method="gateway",
            content=b"HTTP/1.1 200 OK",
        )
        listed_evidence = client.get(
            "/api/v2/engagements/eng-1/evidence", headers=admin
        )
        assert listed_evidence.status_code == 200, listed_evidence.text
        assert listed_evidence.json()[0]["evidence_id"] == evidence.evidence_id

        fetched = client.get(f"/api/v2/evidence/{evidence.evidence_id}", headers=admin)
        assert fetched.status_code == 200, fetched.text
        assert fetched.json()["sha256"] == evidence.sha256

        assert client.get("/api/v2/metrics", headers=admin).status_code == 200
        platform.osint = OsintEngine([_FakeOsintAdapter()])
        osint = client.post(
            "/api/v2/engagements/eng-1/osint",
            headers=admin,
            json={"target": "example.com"},
        )
        assert osint.status_code == 200, osint.text
        assert osint.json()["observations"][0]["value"] == "www.example.com"
        surface = client.get(
            "/api/v2/engagements/eng-1/attack-surface", headers=admin
        )
        assert surface.status_code == 200
        assert surface.json() == []
        assert client.get("/api/v2/agents", headers=admin).json() == []
        decisions = client.get("/api/v2/policy/decisions", headers=admin)
        assert decisions.status_code == 200
        settings = client.get("/api/v2/settings", headers=admin)
        assert settings.status_code == 200
        assert settings.json()["authorization_secret"] == "[REDACTED]"

        created_ioc = client.post(
            "/api/v2/engagements/eng-1/cti",
            headers=admin,
            json={"value": "evil.example", "source": "test", "tlp": "amber"},
        )
        assert created_ioc.status_code == 201, created_ioc.text
        cti = client.get("/api/v2/engagements/eng-1/cti", headers=admin)
        assert cti.status_code == 200
        assert cti.json()[0]["value"] == "evil.example"

        simulation = client.post(
            "/api/v2/engagements/eng-1/simulation",
            headers=admin,
            json={"techniques": ["T1046"], "detections": []},
        )
        assert simulation.status_code == 200, simulation.text
        assert simulation.json()["simulated"] is True
        assert simulation.json()["coverage_ratio"] == 0.0

        memory = client.post(
            "/api/v2/engagements/eng-1/memory",
            headers=admin,
            json={"text": "OpenSSH exposed on port 22", "kind": "finding"},
        )
        assert memory.status_code == 201, memory.text
        found = client.get(
            "/api/v2/engagements/eng-1/memory",
            headers=admin,
            params={"q": "OpenSSH"},
        )
        assert found.status_code == 200, found.text
        assert found.json()[0]["record"]["text"].startswith("OpenSSH")

        report_payload = {
            "title": "Assessment",
            "format": "markdown",
            "findings": [
                {
                    "finding_id": "f-1",
                    "asset": "example.com",
                    "title": "Exposed service",
                    "description": "Observed with evidence.",
                    "severity": "high",
                    "state": "observed",
                    "confidence": 0.8,
                    "source": "test",
                    "evidence_ids": [evidence.evidence_id],
                }
            ],
        }
        report = client.post(
            "/api/v2/engagements/eng-1/reports", headers=admin, json=report_payload
        )
        assert report.status_code == 200, report.text
        assert "Exposed service" in report.text
        pdf_payload = dict(report_payload, format="pdf")
        pdf = client.post(
            "/api/v2/engagements/eng-1/reports", headers=admin, json=pdf_payload
        )
        assert pdf.status_code == 200, pdf.text
        assert pdf.content.startswith(b"%PDF")

        mitre = client.post(
            "/api/v2/mitre/coverage",
            headers=admin,
            json={
                "catalog": {
                    "version": "test",
                    "tactics": [{"id": "TA0001", "name": "Initial Access", "shortname": "initial-access"}],
                    "techniques": [{"id": "T1566", "name": "Phishing", "tactics": ["initial-access"]}],
                },
                "techniques": ["T1566"],
            },
        )
        assert mitre.status_code == 200, mitre.text
        assert mitre.json()["coverage_ratio"] == 1.0

        evaluation = client.post(
            "/api/v2/evaluation",
            headers=admin,
            json={
                "cases": [
                    {"case_id": "c1", "expected": 2, "actual": 2},
                    {"case_id": "c2", "expected": 4, "actual": 3},
                ]
            },
        )
        assert evaluation.status_code == 200, evaluation.text
        assert evaluation.json()["score"] == 0.5


def test_v2_is_tenant_isolated(tmp_path: Path) -> None:
    platform = _platform(tmp_path)
    app = create_app(_settings(tmp_path), platform=platform)
    admin = {"Authorization": f"Bearer {ADMIN_KEY}"}
    with TestClient(app) as client:
        client.post(
            "/api/v2/engagements",
            headers=admin,
            json={
                "engagement_id": "eng-1",
                "targets": ["example.com"],
                "operations": ["passive_osint", "report_generate"],
                "hours": 1,
            },
        )
        created = client.post(
            "/api/v1/users",
            headers=admin,
            json={"username": "other", "tenant_id": "tenant-other"},
        )
        assert created.status_code == 201
        other = {"Authorization": f"Bearer {created.json()['api_key']}"}
        assert client.get("/api/v2/engagements", headers=other).json() == []
        assert (
            client.get("/api/v2/engagements/eng-1/events", headers=other).status_code
            == 404
        )
        assert client.get("/api/v2/engagements/nope", headers=other).status_code == 404

        class FakeNvdGateway:
            async def get(self, url, **kwargs):
                from types import SimpleNamespace

                return SimpleNamespace(
                    status_code=200,
                    content=b"",
                    json=lambda: {
                        "vulnerabilities": [
                            {
                                "cve": {
                                    "id": "CVE-2024-1234",
                                    "descriptions": [{"lang": "en", "value": "nginx issue"}],
                                    "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH"}}]},
                                    "configurations": [{"nodes": [{"cpeMatch": [{"criteria": "cpe:2.3:a:f5:nginx:1.25.0:*:*:*:*:*:*:*"}]}]}],
                                }
                            }
                        ]
                    },
                )

        platform.gateway = FakeNvdGateway()
        vulns = client.post(
            "/api/v2/engagements/eng-1/vulnerabilities",
            headers=admin,
            json={"product": "nginx", "version": "1.25.0"},
        )
        assert vulns.status_code == 200, vulns.text
        assert vulns.json()[0]["cve"]["cve_id"] == "CVE-2024-1234"


def test_v2_revoke_and_validation(tmp_path: Path) -> None:
    platform = _platform(tmp_path)
    app = create_app(_settings(tmp_path), platform=platform)
    admin = {"Authorization": f"Bearer {ADMIN_KEY}"}
    with TestClient(app) as client:
        assert (
            client.post(
                "/api/v2/engagements",
                headers=admin,
                json={"engagement_id": "bad", "targets": [], "operations": []},
            ).status_code
            == 422
        )
        client.post(
            "/api/v2/engagements",
            headers=admin,
            json={
                "engagement_id": "eng-1",
                "targets": ["example.com"],
                "operations": ["passive_osint"],
                "hours": 1,
            },
        )
        revoked = client.post(
            "/api/v2/engagements/eng-1/revoke",
            headers=admin,
            json={"reason": "operator stop"},
        )
        assert revoked.status_code == 200
        assert platform.authorization.is_engagement_revoked("eng-1")
