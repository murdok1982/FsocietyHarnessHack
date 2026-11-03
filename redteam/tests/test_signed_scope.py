from __future__ import annotations

from datetime import date
from pathlib import Path

import pytest
import yaml

from redteam.core.guardrails import (
    HarnessGuardrails,
    ScopePolicy,
    ScopeViolation,
    sign_scope_file,
)

SECRET = "test-secret-with-enough-entropy"


def _write_scope(path: Path, *, targets: list[str] | None = None) -> None:
    payload = {
        "engagement": "test-engagement",
        "authorized_until": "2030-12-31",
        "targets": targets or ["target.test"],
        "signature": "",
    }
    path.write_text(yaml.safe_dump(payload, sort_keys=False), encoding="utf-8")


def test_signed_scope_roundtrip(tmp_path: Path) -> None:
    path = tmp_path / "scope.yaml"
    _write_scope(path)
    sign_scope_file(path, SECRET)

    policy = ScopePolicy.from_yaml(path, secret=SECRET, require_signature=True)

    assert policy.signed is True
    assert policy.engagement == "test-engagement"
    assert policy.authorized_until == date(2030, 12, 31)
    assert policy.covers("target.test")
    assert policy.covers("api.target.test")
    assert not policy.covers("evil.example")


def test_signed_scope_rejects_wrong_secret(tmp_path: Path) -> None:
    path = tmp_path / "scope.yaml"
    _write_scope(path)
    sign_scope_file(path, SECRET)

    with pytest.raises(ScopeViolation, match="firma"):
        ScopePolicy.from_yaml(path, secret="wrong", require_signature=True)


def test_signed_scope_detects_tampering(tmp_path: Path) -> None:
    path = tmp_path / "scope.yaml"
    _write_scope(path)
    sign_scope_file(path, SECRET)

    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    data["targets"] = ["evil.example"]
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")

    with pytest.raises(ScopeViolation, match="firma"):
        ScopePolicy.from_yaml(path, secret=SECRET, require_signature=True)


def test_unsigned_scope_requires_signature_in_live(tmp_path: Path) -> None:
    path = tmp_path / "scope.yaml"
    _write_scope(path)

    with pytest.raises(ScopeViolation, match="no está firmado"):
        ScopePolicy.from_yaml(path, secret=SECRET, require_signature=True)


def test_harness_guardrails_from_signed_yaml(tmp_path: Path) -> None:
    path = tmp_path / "scope.yaml"
    _write_scope(path)
    sign_scope_file(path, SECRET)

    guardrails = HarnessGuardrails.from_yaml(
        path, secret=SECRET, require_signature=True
    )

    assert guardrails.signed is True
    assert guardrails.validate_target("target.test")
    assert not guardrails.validate_target("out-of-scope.test")
