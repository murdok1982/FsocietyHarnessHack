from __future__ import annotations

import time
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from redteam.api.app import create_app
from redteam.api.settings import Settings
from redteam.core.guardrails import sign_scope_file

SECRET = "api-test-secret-with-entropy"
ADMIN_KEY = "rt_admin_testsecret"


def _scope_file(path: Path, *, targets: list[str], signed: bool = True) -> Path:
    payload = {
        "engagement": "api-test",
        "authorized_until": "2030-12-31",
        "targets": targets,
        "signature": "",
    }
    path.write_text(yaml.safe_dump(payload, sort_keys=False), encoding="utf-8")
    if signed:
        sign_scope_file(path, SECRET)
    return path


def _settings(tmp_path: Path, scope_path: Path, **overrides) -> Settings:
    values = dict(
        db_path=tmp_path / "api.db",
        scope_path=scope_path,
        scope_secret_env="REDTEAM_SCOPE_SECRET",
        require_signed_scope=True,
        admin_username="admin",
        admin_api_key=ADMIN_KEY,
        rate_limit_capacity=1000,
        rate_limit_refill=1000.0,
        max_concurrent_missions=2,
        mission_timeout=10.0,
        report_dir=tmp_path / "reports",
        memory_path=tmp_path / "memory.json",
        api_docs=False,
    )
    values.update(overrides)
    return Settings(**values)


def _wait_for_status(
    client: TestClient, headers: dict[str, str], mission_id: str, timeout: float = 5.0
) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        response = client.get(f"/api/v1/missions/{mission_id}", headers=headers)
        assert response.status_code == 200
        mission = response.json()
        if mission["status"] in {"completed", "failed", "cancelled"}:
            return mission
        time.sleep(0.05)
    raise AssertionError(f"la misión {mission_id} no terminó a tiempo")


def test_api_auth_and_multiuser_isolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("REDTEAM_SCOPE_SECRET", SECRET)
    scope = _scope_file(tmp_path / "scope.yaml", targets=["target.test"])
    app = create_app(_settings(tmp_path, scope))
    admin_headers = {"Authorization": f"Bearer {ADMIN_KEY}"}

    with TestClient(app) as client:
        assert client.get("/").status_code == 200
        assert client.get("/api/v1/users/me").status_code == 401

        me = client.get("/api/v1/users/me", headers=admin_headers)
        assert me.status_code == 200
        assert me.json()["role"] == "admin"

        created = client.post(
            "/api/v1/users",
            headers=admin_headers,
            json={"username": "operator", "role": "user"},
        )
        assert created.status_code == 201
        operator_key = created.json()["api_key"]
        operator_headers = {"Authorization": f"Bearer {operator_key}"}

        mission = client.post(
            "/api/v1/missions",
            headers=operator_headers,
            json={"target": "target.test", "mode": "simulation"},
        )
        assert mission.status_code == 202
        mission_id = mission.json()["id"]

        admin_mission = client.post(
            "/api/v1/missions",
            headers=admin_headers,
            json={"target": "target.test", "mode": "simulation"},
        )
        assert admin_mission.status_code == 202
        admin_mission_id = admin_mission.json()["id"]

        hidden = client.get(
            f"/api/v1/missions/{admin_mission_id}", headers=operator_headers
        )
        assert hidden.status_code == 404

        finished = _wait_for_status(client, operator_headers, mission_id)
        assert finished["status"] == "completed"

        events = client.get(
            f"/api/v1/missions/{mission_id}/events", headers=operator_headers
        )
        assert events.status_code == 200
        topics = [event["topic"] for event in events.json()]
        assert "phase_7_cleanup_completed" in topics

        report = client.get(
            f"/api/v1/missions/{mission_id}/report", headers=operator_headers
        )
        assert report.status_code == 200
        assert "target.test" in report.text


def test_api_rejects_out_of_scope_and_unsigned_live(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("REDTEAM_SCOPE_SECRET", SECRET)
    signed_scope = _scope_file(tmp_path / "signed.yaml", targets=["target.test"])
    app = create_app(_settings(tmp_path, signed_scope))
    headers = {"Authorization": f"Bearer {ADMIN_KEY}"}

    with TestClient(app) as client:
        out_of_scope = client.post(
            "/api/v1/missions",
            headers=headers,
            json={"target": "evil.example", "mode": "simulation"},
        )
        assert out_of_scope.status_code == 403

    unsigned_scope = _scope_file(
        tmp_path / "unsigned.yaml", targets=["target.test"], signed=False
    )
    unsigned_settings = _settings(
        tmp_path,
        unsigned_scope,
        db_path=tmp_path / "unsigned.db",
        require_signed_scope=False,
    )
    unsigned_app = create_app(unsigned_settings)
    with TestClient(unsigned_app) as client:
        live = client.post(
            "/api/v1/missions",
            headers=headers,
            json={"target": "target.test", "mode": "live"},
        )
        assert live.status_code == 403
        assert "firmado" in live.json()["detail"]


def test_api_rate_limit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("REDTEAM_SCOPE_SECRET", SECRET)
    scope = _scope_file(tmp_path / "scope.yaml", targets=["target.test"])
    app = create_app(
        _settings(
            tmp_path,
            scope,
            rate_limit_capacity=2,
            rate_limit_refill=0.001,
        )
    )
    headers = {"Authorization": f"Bearer {ADMIN_KEY}"}

    with TestClient(app) as client:
        assert client.get("/api/v1/users/me", headers=headers).status_code == 200
        assert client.get("/api/v1/users/me", headers=headers).status_code == 200
        limited = client.get("/api/v1/users/me", headers=headers)
        assert limited.status_code == 429
        assert "Retry-After" in limited.headers
