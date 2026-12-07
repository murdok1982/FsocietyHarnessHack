from __future__ import annotations

import logging
import os
import stat
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from redteam.api.app import create_app
from redteam.api.settings import Settings
from redteam.core.guardrails import sign_scope_file

SECRET = "api-hardening-secret-with-entropy"
ADMIN_KEY = "rt_admin_hardeningtest"


def _scope(tmp_path: Path) -> Path:
    path = tmp_path / "scope.yaml"
    path.write_text(
        yaml.safe_dump(
            {
                "engagement": "hardening",
                "authorized_until": "2030-12-31",
                "targets": ["target.test"],
                "signature": "",
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    sign_scope_file(path, SECRET)
    return path


def _settings(tmp_path: Path, **overrides) -> Settings:
    values = dict(
        db_path=tmp_path / "api.db",
        scope_path=_scope(tmp_path),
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


@pytest.fixture(autouse=True)
def _secret(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("REDTEAM_SCOPE_SECRET", SECRET)


def test_api_docs_disabled_by_default_and_strict_csp(tmp_path: Path) -> None:
    app = create_app(_settings(tmp_path))
    with TestClient(app) as client:
        assert client.get("/api/docs").status_code == 404
        index = client.get("/")
        assert index.status_code == 200
        csp = index.headers["content-security-policy"]
        assert "script-src 'self'" in csp
        assert "unsafe-inline" not in csp
        assert "/static/styles.css" in index.text
        assert "/static/app.js" in index.text
        assert "<style>" not in index.text
        assert 'style="' not in index.text


def test_admin_key_is_written_to_private_file_not_logs(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO)
    app = create_app(_settings(tmp_path, admin_api_key=None))
    key_file = tmp_path / "admin_api_key.txt"
    assert key_file.exists()
    mode = stat.S_IMODE(os.stat(key_file).st_mode)
    assert mode == 0o600
    generated = key_file.read_text(encoding="utf-8").strip()
    assert generated.startswith("rt_")
    assert generated not in caplog.text
    with TestClient(app) as client:
        assert client.get("/api/v1/users/me").status_code == 401
        assert (
            client.get(
                "/api/v1/users/me", headers={"Authorization": f"Bearer {generated}"}
            ).status_code
            == 200
        )


def test_key_rotation_invalidates_old_key(tmp_path: Path) -> None:
    app = create_app(_settings(tmp_path))
    admin = {"Authorization": f"Bearer {ADMIN_KEY}"}
    with TestClient(app) as client:
        created = client.post(
            "/api/v1/users", headers=admin, json={"username": "operator"}
        )
        assert created.status_code == 201
        old_key = created.json()["api_key"]
        user_id = created.json()["id"]
        rotated = client.post(
            f"/api/v1/users/{user_id}/rotate", headers=admin
        )
        assert rotated.status_code == 200
        new_key = rotated.json()["api_key"]
        assert new_key != old_key
        assert (
            client.get(
                "/api/v1/users/me", headers={"Authorization": f"Bearer {old_key}"}
            ).status_code
            == 401
        )
        assert (
            client.get(
                "/api/v1/users/me", headers={"Authorization": f"Bearer {new_key}"}
            ).status_code
            == 200
        )


def test_revocation_blocks_key_and_protects_last_admin(tmp_path: Path) -> None:
    app = create_app(_settings(tmp_path))
    admin = {"Authorization": f"Bearer {ADMIN_KEY}"}
    with TestClient(app) as client:
        created = client.post(
            "/api/v1/users", headers=admin, json={"username": "operator"}
        )
        user_id = created.json()["id"]
        key = created.json()["api_key"]
        revoked = client.post(f"/api/v1/users/{user_id}/revoke", headers=admin)
        assert revoked.status_code == 200
        assert revoked.json()["revoked_at"]
        assert (
            client.get(
                "/api/v1/users/me", headers={"Authorization": f"Bearer {key}"}
            ).status_code
            == 401
        )
        admins = client.get("/api/v1/users", headers=admin).json()
        admin_id = next(item["id"] for item in admins if item["role"] == "admin")
        last_admin = client.post(f"/api/v1/users/{admin_id}/revoke", headers=admin)
        assert last_admin.status_code == 400


def test_expired_api_key_is_rejected(tmp_path: Path) -> None:
    app = create_app(_settings(tmp_path))
    admin = {"Authorization": f"Bearer {ADMIN_KEY}"}
    past = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    with TestClient(app) as client:
        created = client.post(
            "/api/v1/users",
            headers=admin,
            json={"username": "expired", "expires_at": past},
        )
        assert created.status_code == 201
        key = created.json()["api_key"]
        assert (
            client.get(
                "/api/v1/users/me", headers={"Authorization": f"Bearer {key}"}
            ).status_code
            == 401
        )


def test_readiness_and_request_id(tmp_path: Path) -> None:
    app = create_app(_settings(tmp_path))
    admin = {"Authorization": f"Bearer {ADMIN_KEY}"}
    with TestClient(app) as client:
        ready = client.get("/api/v1/readiness", headers=admin)
        assert ready.status_code == 200
        assert ready.json()["ready"] is True
        response = client.get("/api/v1/users/me", headers=admin)
        assert response.headers["x-request-id"]
        invalid = client.post("/api/v1/users", headers=admin, json={"username": "x"})
        assert invalid.status_code == 422
        assert invalid.json()["code"] == "validation_error"
        assert invalid.json()["request_id"]
