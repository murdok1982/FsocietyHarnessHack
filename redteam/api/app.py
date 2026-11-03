"""API FastAPI + dashboard para FsocietyHarnessHack."""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles

from redteam.api.auth import current_user, get_db, require_admin
from redteam.api.missions import MissionService
from redteam.api.rate_limit import RateLimitMiddleware, TokenBucketLimiter
from redteam.api.schemas import (
    EventOut,
    HealthOut,
    MissionCreate,
    MissionOut,
    ScopeOut,
    UserCreate,
    UserCreated,
    UserOut,
)
from redteam.api.settings import Settings
from redteam.api.store import Database
from redteam.core.guardrails import HarnessGuardrails, ScopePolicy, ScopeViolation

logger = logging.getLogger("redteam.api")
VERSION = "0.2.0-wip"
STATIC_DIR = Path(__file__).parent / "static"


def _load_guardrails(settings: Settings) -> HarnessGuardrails:
    path = Path(settings.scope_path)
    if not path.exists():
        fallback = Path("redteam/authorized_scope.example.yaml")
        if fallback.exists():
            logger.warning("No existe %s; usando %s", path, fallback)
            path = fallback
        else:
            raise RuntimeError(
                f"No existe el alcance {path}. Copia authorized_scope.example.yaml."
            )
    secret = os.environ.get(settings.scope_secret_env)
    policy = ScopePolicy.from_yaml(
        path, secret=secret, require_signature=settings.require_signed_scope
    )
    return HarnessGuardrails(policy=policy)


def get_guardrails(request: Request) -> HarnessGuardrails:
    return request.app.state.guardrails


def get_missions(request: Request) -> MissionService:
    return request.app.state.missions


def _owner_filter(user: dict[str, Any]) -> str | None:
    return None if user["role"] == "admin" else user["id"]


def _get_mission_or_404(
    service: MissionService, mission_id: str, user: dict[str, Any]
) -> dict[str, Any]:
    mission = service.get_mission(mission_id, owner_id=_owner_filter(user))
    if mission is None:
        raise HTTPException(status_code=404, detail="misión no encontrada")
    return mission


def _safe_report_path(mission: dict[str, Any], settings: Settings) -> Path:
    report_path = mission.get("report_path")
    if not report_path:
        raise HTTPException(status_code=404, detail="la misión no tiene informe")
    candidate = Path(report_path).resolve()
    base = settings.report_dir.resolve()
    if base not in candidate.parents and candidate != base:
        raise HTTPException(status_code=404, detail="informe fuera del directorio permitido")
    if not candidate.exists() or not candidate.is_file():
        raise HTTPException(status_code=404, detail="informe no generado todavía")
    return candidate


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    app = FastAPI(
        title="FsocietyHarnessHack API",
        description=(
            "Orquestación de reconocimiento autorizado y kill chain simulada. "
            "WIP / solo uso autorizado."
        ),
        version=VERSION,
        docs_url="/api/docs" if settings.api_docs else None,
        redoc_url=None,
        openapi_url="/api/openapi.json" if settings.api_docs else None,
    )

    db = Database(settings.db_path)
    admin_key = db.ensure_admin(settings.admin_username, settings.admin_api_key)
    if admin_key:
        logger.warning(
            "Admin API key generada para '%s': %s "
            "(define REDTEAM_ADMIN_API_KEY para controlarla)",
            settings.admin_username,
            admin_key,
        )
    elif settings.admin_api_key:
        existing = db.authenticate(settings.admin_api_key)
        if existing is None or existing["role"] != "admin":
            logger.warning(
                "REDTEAM_ADMIN_API_KEY no corresponde a un admin existente; "
                "revisa la base de datos o elimina %s para re-inicializar.",
                settings.db_path,
            )

    guardrails = _load_guardrails(settings)
    service = MissionService(db, guardrails, settings)

    app.state.settings = settings
    app.state.db = db
    app.state.guardrails = guardrails
    app.state.missions = service

    limiter = TokenBucketLimiter(
        capacity=settings.rate_limit_capacity,
        refill_per_second=settings.rate_limit_refill,
    )
    app.add_middleware(RateLimitMiddleware, limiter=limiter)
    if settings.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=list(settings.cors_origins),
            allow_credentials=True,
            allow_methods=["GET", "POST", "OPTIONS"],
            allow_headers=["Authorization", "Content-Type", "X-API-Key"],
        )

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
            "connect-src 'self'; frame-ancestors 'none'",
        )
        return response

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/health", response_model=HealthOut)
    @app.get("/api/v1/health", response_model=HealthOut)
    async def health() -> HealthOut:
        return HealthOut(status="ok", version=VERSION)

    @app.get("/", response_class=HTMLResponse, response_model=None, include_in_schema=False)
    async def dashboard() -> HTMLResponse | FileResponse:
        index = STATIC_DIR / "index.html"
        if index.exists():
            return FileResponse(index, media_type="text/html")
        return HTMLResponse(
            "<h1>FsocietyHarnessHack</h1><p>Dashboard no instalado.</p>",
            status_code=200,
        )

    @app.get("/api/v1/scope", response_model=ScopeOut)
    async def scope(
        _user: dict[str, Any] = Depends(current_user),
        state_guardrails: HarnessGuardrails = Depends(get_guardrails),
    ) -> ScopeOut:
        policy = state_guardrails.policy
        return ScopeOut(
            engagement=policy.engagement,
            authorized_until=policy.authorized_until.isoformat(),
            targets=list(policy.targets),
            signed=policy.signed,
        )

    @app.get("/api/v1/users/me", response_model=UserOut)
    async def me(user: dict[str, Any] = Depends(current_user)) -> UserOut:
        return UserOut(**user)

    @app.get("/api/v1/users", response_model=list[UserOut])
    async def list_users(
        _admin: dict[str, Any] = Depends(require_admin),
        state_db: Database = Depends(get_db),
    ) -> list[UserOut]:
        return [UserOut(**user) for user in state_db.list_users()]

    @app.post(
        "/api/v1/users",
        response_model=UserCreated,
        status_code=status.HTTP_201_CREATED,
    )
    async def create_user(
        payload: UserCreate,
        _admin: dict[str, Any] = Depends(require_admin),
        state_db: Database = Depends(get_db),
    ) -> UserCreated:
        try:
            created = state_db.create_user(payload.username, role=payload.role)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return UserCreated(**created)

    @app.post(
        "/api/v1/missions",
        response_model=MissionOut,
        status_code=status.HTTP_202_ACCEPTED,
    )
    async def create_mission(
        payload: MissionCreate,
        user: dict[str, Any] = Depends(current_user),
        service: MissionService = Depends(get_missions),
    ) -> MissionOut:
        try:
            mission = await service.create(
                user["id"],
                target=payload.target,
                mode=payload.mode,
                profile=payload.attack_profile,
                ports=payload.ports,
            )
        except ScopeViolation as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return MissionOut(**mission)

    @app.get("/api/v1/missions", response_model=list[MissionOut])
    async def list_missions(
        user: dict[str, Any] = Depends(current_user),
        service: MissionService = Depends(get_missions),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> list[MissionOut]:
        missions = service.list_missions(
            owner_id=_owner_filter(user), limit=limit, offset=offset
        )
        return [MissionOut(**mission) for mission in missions]

    @app.get("/api/v1/missions/{mission_id}", response_model=MissionOut)
    async def get_mission(
        mission_id: str,
        user: dict[str, Any] = Depends(current_user),
        service: MissionService = Depends(get_missions),
    ) -> MissionOut:
        return MissionOut(**_get_mission_or_404(service, mission_id, user))

    @app.get("/api/v1/missions/{mission_id}/events", response_model=list[EventOut])
    async def list_events(
        mission_id: str,
        user: dict[str, Any] = Depends(current_user),
        service: MissionService = Depends(get_missions),
        after: int = Query(default=0, ge=0),
        limit: int = Query(default=200, ge=1, le=500),
    ) -> list[EventOut]:
        _get_mission_or_404(service, mission_id, user)
        events = service.list_events(
            mission_id,
            owner_id=_owner_filter(user),
            after_id=after,
            limit=limit,
        )
        return [EventOut(**event) for event in events]

    @app.get(
        "/api/v1/missions/{mission_id}/report",
        response_model=None,
        include_in_schema=False,
    )
    async def get_report(
        mission_id: str,
        user: dict[str, Any] = Depends(current_user),
        service: MissionService = Depends(get_missions),
    ) -> FileResponse:
        mission = _get_mission_or_404(service, mission_id, user)
        report = _safe_report_path(mission, settings)
        return FileResponse(report, media_type="text/markdown; charset=utf-8")

    @app.post("/api/v1/missions/{mission_id}/cancel", response_model=MissionOut)
    async def cancel_mission(
        mission_id: str,
        user: dict[str, Any] = Depends(current_user),
        service: MissionService = Depends(get_missions),
    ) -> MissionOut:
        mission = _get_mission_or_404(service, mission_id, user)
        cancelled = await service.cancel(mission_id, owner_id=mission["owner_id"])
        if cancelled is None:
            raise HTTPException(status_code=404, detail="misión no encontrada")
        return MissionOut(**cancelled)

    return app
