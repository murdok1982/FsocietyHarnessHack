"""Configuración de la API de redteam.

Los valores por defecto son deliberadamente seguros: documentación pública
desactivada, alcance firmado obligatorio, límites de memoria en el rate
limiter y sin orígenes CORS.  Cualquier relajación debe ser explícita.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _default_scope_path() -> Path:
    configured = os.environ.get("REDTEAM_SCOPE_PATH")
    if configured:
        return Path(configured)
    real = Path("redteam/authorized_scope.yaml")
    return real if real.exists() else Path("redteam/authorized_scope.example.yaml")


@dataclass(slots=True)
class Settings:
    db_path: Path = Path("redteam/api/redteam.db")
    scope_path: Path = field(default_factory=_default_scope_path)
    scope_secret_env: str = "REDTEAM_SCOPE_SECRET"
    require_signed_scope: bool = True
    allow_example_scope: bool = False
    admin_username: str = "admin"
    admin_api_key: str | None = None
    admin_key_file: Path | None = None
    rate_limit_capacity: int = 60
    rate_limit_refill: float = 1.0
    rate_limit_max_buckets: int = 10_000
    max_concurrent_missions: int = 2
    mission_timeout: float = 180.0
    report_dir: Path = Path("reports")
    memory_path: Path = Path("redteam/vector_db/memory.json")
    cors_origins: tuple[str, ...] = ()
    api_docs: bool = False

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            db_path=Path(os.environ.get("REDTEAM_DB_PATH", "redteam/api/redteam.db")),
            scope_path=_default_scope_path(),
            scope_secret_env=os.environ.get(
                "REDTEAM_SCOPE_SECRET_ENV", "REDTEAM_SCOPE_SECRET"
            ),
            require_signed_scope=_env_bool("REDTEAM_REQUIRE_SIGNED_SCOPE", True),
            allow_example_scope=_env_bool("REDTEAM_ALLOW_EXAMPLE_SCOPE", False),
            admin_username=os.environ.get("REDTEAM_ADMIN_USER", "admin"),
            admin_api_key=os.environ.get("REDTEAM_ADMIN_API_KEY") or None,
            rate_limit_capacity=int(os.environ.get("REDTEAM_RATE_LIMIT_CAPACITY", "60")),
            rate_limit_refill=float(os.environ.get("REDTEAM_RATE_LIMIT_REFILL", "1.0")),
            rate_limit_max_buckets=int(
                os.environ.get("REDTEAM_RATE_LIMIT_MAX_BUCKETS", "10000")
            ),
            max_concurrent_missions=int(
                os.environ.get("REDTEAM_MAX_CONCURRENT_MISSIONS", "2")
            ),
            mission_timeout=float(os.environ.get("REDTEAM_MISSION_TIMEOUT", "180")),
            report_dir=Path(os.environ.get("REDTEAM_REPORT_DIR", "reports")),
            memory_path=Path(
                os.environ.get("REDTEAM_MEMORY_PATH", "redteam/vector_db/memory.json")
            ),
            cors_origins=tuple(
                origin.strip()
                for origin in os.environ.get("REDTEAM_CORS_ORIGINS", "").split(",")
                if origin.strip()
            ),
            api_docs=_env_bool("REDTEAM_API_DOCS", False),
        )
