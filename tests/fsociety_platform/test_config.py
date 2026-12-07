from __future__ import annotations

import pytest

from fsociety.config import Environment, PlatformSettings
from fsociety.shared.errors import ConfigurationError


def test_development_defaults_are_safe(tmp_path) -> None:
    settings = PlatformSettings.from_env({"FSOCIETY_DATA_DIR": str(tmp_path)})
    assert settings.environment is Environment.DEVELOPMENT
    assert settings.api_docs_enabled is False
    assert settings.allow_private_targets is False
    assert settings.network_allow_insecure_tls is False
    settings.ensure_directories()
    assert (tmp_path).exists()


def test_production_requires_secret() -> None:
    with pytest.raises(ConfigurationError, match="AUTHORIZATION_SECRET"):
        PlatformSettings.from_env({"FSOCIETY_ENVIRONMENT": "production"})


def test_production_accepts_hardened_configuration(tmp_path) -> None:
    settings = PlatformSettings.from_env(
        {
            "FSOCIETY_ENVIRONMENT": "production",
            "FSOCIETY_AUTHORIZATION_SECRET": "x" * 32,
            "FSOCIETY_DATA_DIR": str(tmp_path),
        }
    )
    assert settings.is_production


def test_wildcard_cors_with_credentials_is_rejected() -> None:
    with pytest.raises(ConfigurationError, match="wildcard CORS"):
        PlatformSettings.from_env(
            {"FSOCIETY_CORS_ORIGINS": "*", "FSOCIETY_CORS_ALLOW_CREDENTIALS": "1"}
        )


def test_secret_is_redacted_from_repr() -> None:
    secret = "super-secret-value-that-must-not-leak"
    settings = PlatformSettings(authorization_secret=secret)
    assert secret not in repr(settings)
    assert secret not in str(settings.redacted())


def test_invalid_boolean_is_reported() -> None:
    with pytest.raises(ConfigurationError):
        PlatformSettings.from_env({"FSOCIETY_API_DOCS_ENABLED": "maybe"})
