"""Servidor Uvicorn para la API de FsocietyHarnessHack."""

from __future__ import annotations

import os

import uvicorn


def main() -> None:
    host = os.environ.get("REDTEAM_HOST", "127.0.0.1")
    port = int(os.environ.get("REDTEAM_PORT", "8000"))
    log_level = os.environ.get("REDTEAM_LOG_LEVEL", "info")
    uvicorn.run(
        "redteam.api.app:create_app",
        factory=True,
        host=host,
        port=port,
        log_level=log_level,
    )


if __name__ == "__main__":
    main()
