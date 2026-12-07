"""Typed, validated platform configuration.

Secrets are read from the environment and excluded from representations.
Production validation fails closed: unsafe defaults (private targets,
unauthenticated docs, wildcard CORS) cannot silently reach production.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Mapping

from fsociety.shared.errors import ConfigurationError


class Environment(str, Enum):
    DEVELOPMENT = "development"
    TEST = "test"
    PRODUCTION = "production"


def _env_bool(env: Mapping[str, str], name: str, default: bool) -> bool:
    raw = env.get(name)
    if raw is None:
        return default
    value = raw.strip().lower()
    if value in {"1", "true", "yes", "on"}:
        return True
    if value in {"0", "false", "no", "off"}:
        return False
    raise ConfigurationError(f"{name} must be a boolean")


def _env_int(env: Mapping[str, str], name: str, default: int) -> int:
    raw = env.get(name)
    if raw is None:
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise ConfigurationError(f"{name} must be an integer") from exc


def _env_float(env: Mapping[str, str], name: str, default: float) -> float:
    raw = env.get(name)
    if raw is None:
        return default
    try:
        return float(raw)
    except ValueError as exc:
        raise ConfigurationError(f"{name} must be a number") from exc


@dataclass(slots=True)
class PlatformSettings:
    environment: Environment = Environment.DEVELOPMENT
    data_dir: Path = Path("data")
    event_db_path: Path = Path("data/events.db")
    evidence_db_path: Path = Path("data/evidence.db")
    audit_db_path: Path = Path("data/audit.db")
    evidence_key_path: Path = Path("data/evidence_signing.key")
    authorization_secret: str = field(default="", repr=False)
    authorization_key_id: str = "local-v1"
    authorization_ttl_hours: int = 24
    allow_private_targets: bool = False
    require_resolved_ip_scope: bool = False
    api_docs_enabled: bool = False
    cors_origins: tuple[str, ...] = ()
    cors_allow_credentials: bool = True
    api_rate_limit_capacity: int = 60
    api_rate_limit_refill: float = 1.0
    api_rate_limit_max_buckets: int = 10_000
    network_max_response_bytes: int = 2_000_000
    network_max_concurrent: int = 16
    network_allow_insecure_tls: bool = False
    log_level: str = "INFO"
    public_base_url: str = "http://127.0.0.1:8000"

    @classmethod
    def from_env(
        cls, env: Mapping[str, str] | None = None, *, prefix: str = "FSOCIETY_"
    ) -> "PlatformSettings":
        values = os.environ if env is None else env

        def read(name: str, default: str | None = None) -> str | None:
            return values.get(prefix + name, default)

        environment = Environment(read("ENVIRONMENT", "development").lower())
        data_dir = Path(read("DATA_DIR", "data") or "data")
        settings = cls(
            environment=environment,
            data_dir=data_dir,
            event_db_path=Path(read("EVENT_DB_PATH", str(data_dir / "events.db"))),
            evidence_db_path=Path(read("EVIDENCE_DB_PATH", str(data_dir / "evidence.db"))),
            audit_db_path=Path(read("AUDIT_DB_PATH", str(data_dir / "audit.db"))),
            evidence_key_path=Path(
                read("EVIDENCE_KEY_PATH", str(data_dir / "evidence_signing.key"))
            ),
            authorization_secret=read("AUTHORIZATION_SECRET", "") or "",
            authorization_key_id=read("AUTHORIZATION_KEY_ID", "local-v1") or "local-v1",
            authorization_ttl_hours=_env_int(values, prefix + "AUTHORIZATION_TTL_HOURS", 24),
            allow_private_targets=_env_bool(values, prefix + "ALLOW_PRIVATE_TARGETS", False),
            require_resolved_ip_scope=_env_bool(
                values, prefix + "REQUIRE_RESOLVED_IP_SCOPE", False
            ),
            api_docs_enabled=_env_bool(values, prefix + "API_DOCS_ENABLED", False),
            cors_origins=tuple(
                origin.strip()
                for origin in (read("CORS_ORIGINS", "") or "").split(",")
                if origin.strip()
            ),
            cors_allow_credentials=_env_bool(
                values, prefix + "CORS_ALLOW_CREDENTIALS", True
            ),
            api_rate_limit_capacity=_env_int(values, prefix + "RATE_LIMIT_CAPACITY", 60),
            api_rate_limit_refill=_env_float(values, prefix + "RATE_LIMIT_REFILL", 1.0),
            api_rate_limit_max_buckets=_env_int(
                values, prefix + "RATE_LIMIT_MAX_BUCKETS", 10_000
            ),
            network_max_response_bytes=_env_int(
                values, prefix + "NETWORK_MAX_RESPONSE_BYTES", 2_000_000
            ),
            network_max_concurrent=_env_int(values, prefix + "NETWORK_MAX_CONCURRENT", 16),
            network_allow_insecure_tls=_env_bool(
                values, prefix + "NETWORK_ALLOW_INSECURE_TLS", False
            ),
            log_level=(read("LOG_LEVEL", "INFO") or "INFO").upper(),
            public_base_url=read("PUBLIC_BASE_URL", "http://127.0.0.1:8000")
            or "http://127.0.0.1:8000",
        )
        settings.validate()
        return settings

    def validate(self) -> None:
        if self.authorization_ttl_hours < 1 or self.authorization_ttl_hours > 24 * 30:
            raise ConfigurationError("authorization_ttl_hours must be between 1 and 720")
        if self.api_rate_limit_capacity < 1:
            raise ConfigurationError("api_rate_limit_capacity must be >= 1")
        if self.api_rate_limit_refill <= 0:
            raise ConfigurationError("api_rate_limit_refill must be positive")
        if self.api_rate_limit_max_buckets < 1:
            raise ConfigurationError("api_rate_limit_max_buckets must be >= 1")
        if self.network_max_response_bytes < 1024:
            raise ConfigurationError("network_max_response_bytes is too small")
        if self.network_max_concurrent < 1:
            raise ConfigurationError("network_max_concurrent must be >= 1")
        if any(origin == "*" for origin in self.cors_origins) and self.cors_allow_credentials:
            raise ConfigurationError(
                "wildcard CORS cannot be combined with allow_credentials"
            )
        if self.environment is Environment.PRODUCTION:
            if len(self.authorization_secret.encode("utf-8")) < 32:
                raise ConfigurationError(
                    "production requires FSOCIETY_AUTHORIZATION_SECRET with >=32 bytes"
                )
            if self.allow_private_targets:
                raise ConfigurationError("private targets are forbidden in production")
            if self.network_allow_insecure_tls:
                raise ConfigurationError("insecure TLS is forbidden in production")
            if self.api_docs_enabled:
                raise ConfigurationError("public API documentation must be disabled in production")
            if any(origin == "*" for origin in self.cors_origins):
                raise ConfigurationError("wildcard CORS is forbidden in production")

    @property
    def is_production(self) -> bool:
        return self.environment is Environment.PRODUCTION

    def ensure_directories(self) -> None:
        for path in (
            self.data_dir,
            self.event_db_path.parent,
            self.evidence_db_path.parent,
            self.audit_db_path.parent,
            self.evidence_key_path.parent,
        ):
            Path(path).mkdir(parents=True, exist_ok=True)

    def redacted(self) -> dict[str, Any]:
        return {
            "environment": self.environment.value,
            "data_dir": str(self.data_dir),
            "event_db_path": str(self.event_db_path),
            "evidence_db_path": str(self.evidence_db_path),
            "audit_db_path": str(self.audit_db_path),
            "evidence_key_path": str(self.evidence_key_path),
            "authorization_secret": "[REDACTED]" if self.authorization_secret else "",
            "authorization_key_id": self.authorization_key_id,
            "authorization_ttl_hours": self.authorization_ttl_hours,
            "allow_private_targets": self.allow_private_targets,
            "require_resolved_ip_scope": self.require_resolved_ip_scope,
            "api_docs_enabled": self.api_docs_enabled,
            "cors_origins": list(self.cors_origins),
            "network_max_response_bytes": self.network_max_response_bytes,
            "network_allow_insecure_tls": self.network_allow_insecure_tls,
            "log_level": self.log_level,
        }

    def __repr__(self) -> str:
        return f"PlatformSettings({self.redacted()!r})"
