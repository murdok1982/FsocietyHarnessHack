"""API FastAPI + dashboard para FsocietyHarnessHack."""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from fsociety.api.platform import PlatformServices, build_platform_services
from fsociety.api.security import configure_cors, install_security_middleware
from fsociety.shared.errors import AuthorizationDenied, FsocietyError
from fsociety.shared.logging import get_request_id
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
from redteam.api.v2 import create_v2_router
from redteam.core.guardrails import HarnessGuardrails, ScopePolicy, ScopeViolation

logger = logging.getLogger("redteam.api")
VERSION = "0.3.0"
STATIC_DIR = Path(__file__).parent / "static"


def _load_guardrails(settings: Settings) -> HarnessGuardrails:
    path = Path(settings.scope_path)
    if not path.exists():
        fallback = Path("redteam/authorized_scope.example.yaml")
        if settings.allow_example_scope and fallback.exists():
            logger.warning(
                "No existe %s; usando %s por REDTEAM_ALLOW_EXAMPLE_SCOPE=1",
                path,
                fallback,
            )
            path = fallback
        else:
            raise RuntimeError(
                f"No existe el alcance {path}. Copia authorized_scope.example.yaml, "
                "edítalo y fírmalo; el fallback de ejemplo está desactivado."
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


def _write_admin_key_file(settings: Settings, api_key: str) -> Path:
    destination = settings.admin_key_file or (settings.db_path.parent / "admin_api_key.txt")
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(api_key + "\n", encoding="utf-8")
    os.chmod(destination, 0o600)
    return destination


def create_app(
    settings: Settings | None = None, platform: PlatformServices | None = None
) -> FastAPI:
    settings = settings or Settings.from_env()
    app = FastAPI(
        title="FsocietyHarnessHack API",
        description=(
            "Orquestación de reconocimiento autorizado y kill chain simulada. "
            "Solo uso autorizado."
        ),
        version=VERSION,
        docs_url="/api/docs" if settings.api_docs else None,
        redoc_url=None,
        openapi_url="/api/openapi.json" if settings.api_docs else None,
    )

    db = Database(settings.db_path)
    admin_key = db.ensure_admin(settings.admin_username, settings.admin_api_key)
    if admin_key:
        destination = _write_admin_key_file(settings, admin_key)
        logger.warning(
            "Admin API key generada para '%s'. Se escribió una sola vez en %s "
            "(permisos 0600). Define REDTEAM_ADMIN_API_KEY para controlarla.",
            settings.admin_username,
            destination,
        )
    elif settings.admin_api_key:
        existing = db.authenticate(settings.admin_api_key)
        if existing is None or existing["role"] != "admin":
            logger.warning(
                "REDTEAM_ADMIN_API_KEY no corresponde a un admin existente o está "
                "expirada/revocada; revisa %s.",
                settings.db_path,
            )

    guardrails = _load_guardrails(settings)
    service = MissionService(db, guardrails, settings)

    app.state.settings = settings
    app.state.db = db
    app.state.guardrails = guardrails
    app.state.missions = service
    if platform is None and os.environ.get("FSOCIETY_AUTHORIZATION_SECRET"):
        try:
            platform = build_platform_services()
        except Exception as exc:  # noqa: BLE001 - v2 is optional
            logger.warning("API v2 deshabilitada: %s", exc)
    app.state.platform = platform

    limiter = TokenBucketLimiter(
        capacity=settings.rate_limit_capacity,
        refill_per_second=settings.rate_limit_refill,
        max_buckets=settings.rate_limit_max_buckets,
    )
    app.add_middleware(RateLimitMiddleware, limiter=limiter)
    configure_cors(
        app, origins=settings.cors_origins, allow_credentials=True
    )
    install_security_middleware(app)

    @app.exception_handler(StarletteHTTPException)
    async def http_exception_handler(
        request: Request, exc: StarletteHTTPException
    ) -> JSONResponse:
        return JSONResponse(
            {
                "detail": exc.detail,
                "code": f"http_{exc.status_code}",
                "request_id": get_request_id(),
            },
            status_code=exc.status_code,
            headers=exc.headers,
        )

    @app.exception_handler(AuthorizationDenied)
    async def authorization_handler(
        request: Request, exc: AuthorizationDenied
    ) -> JSONResponse:
        decision = getattr(exc, "decision", None)
        return JSONResponse(
            {
                "detail": str(exc),
                "code": "authorization_denied",
                "reason": getattr(getattr(decision, "reason", None), "value", None),
                "request_id": get_request_id(),
            },
            status_code=403,
        )

    @app.exception_handler(FsocietyError)
    async def fsociety_handler(request: Request, exc: FsocietyError) -> JSONResponse:
        return JSONResponse(
            {
                "detail": str(exc),
                "code": exc.code,
                "request_id": get_request_id(),
            },
            status_code=400,
        )

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        return JSONResponse(
            {
                "detail": exc.errors(),
                "code": "validation_error",
                "request_id": get_request_id(),
            },
            status_code=422,
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        logger.exception("error no controlado en la API", exc_info=exc)
        return JSONResponse(
            {
                "detail": "internal server error",
                "code": "internal_error",
                "request_id": get_request_id(),
            },
            status_code=500,
        )

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/health", response_model=HealthOut)
    @app.get("/api/v1/health", response_model=HealthOut)
    async def health() -> HealthOut:
        return HealthOut(status="ok", version=VERSION, ready=True)

    @app.get("/api/v1/readiness", response_model=HealthOut)
    async def readiness(
        state_db: Database = Depends(get_db),
        state_guardrails: HarnessGuardrails = Depends(get_guardrails),
    ) -> HealthOut:
        checks = {
            "database": "ok" if state_db.list_users() is not None else "error",
            "scope": "signed" if state_guardrails.signed else "unsigned",
        }
        return HealthOut(status="ok", version=VERSION, ready=True, checks=checks)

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

    @app.post("/api/v1/users/me/rotate", response_model=UserCreated)
    async def rotate_my_key(
        user: dict[str, Any] = Depends(current_user),
        state_db: Database = Depends(get_db),
    ) -> UserCreated:
        key = state_db.rotate_key(user["id"])
        updated = state_db.get_user(user["id"])
        if updated is None:
            raise HTTPException(status_code=404, detail="usuario no encontrado")
        return UserCreated(**updated, api_key=key)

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
            created = state_db.create_user(
                payload.username,
                role=payload.role,
                tenant_id=payload.tenant_id,
                expires_at=payload.expires_at.isoformat() if payload.expires_at else None,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return UserCreated(**created)

    @app.post("/api/v1/users/{user_id}/rotate", response_model=UserCreated)
    async def rotate_user_key(
        user_id: str,
        _admin: dict[str, Any] = Depends(require_admin),
        state_db: Database = Depends(get_db),
    ) -> UserCreated:
        try:
            key = state_db.rotate_key(user_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        updated = state_db.get_user(user_id)
        if updated is None:
            raise HTTPException(status_code=404, detail="usuario no encontrado")
        return UserCreated(**updated, api_key=key)

    @app.post("/api/v1/users/{user_id}/revoke", response_model=UserOut)
    async def revoke_user(
        user_id: str,
        _admin: dict[str, Any] = Depends(require_admin),
        state_db: Database = Depends(get_db),
    ) -> UserOut:
        try:
            state_db.revoke_user(user_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        updated = state_db.get_user(user_id)
        if updated is None:
            raise HTTPException(status_code=404, detail="usuario no encontrado")
        return UserOut(**updated)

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

    if platform is not None:
        app.include_router(create_v2_router())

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
