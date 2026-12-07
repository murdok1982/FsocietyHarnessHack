"""Versioned, tenant-scoped platform API (v2).

All resources are scoped by the authenticated user's tenant.  Engagement
documents are the source of truth for visibility and operations.  The router
is deliberately additive; v1 remains a compatibility API.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, Field

from fsociety.api.platform import PlatformServices
from fsociety.domain.findings import FindingState
from fsociety.intelligence.cti.models import Ioc, Tlp
from fsociety.evaluation.lab import EvalCase, EvaluationLab
from fsociety.intelligence.mitre.catalog import CoverageAnalyzer, MitreCatalog
from fsociety.intelligence.osint.engine import OsintExecutionContext
from fsociety.intelligence.vulnerability.models import VulnerabilityIntelligence
from fsociety.intelligence.vulnerability.nvd import NvdAdapter
from fsociety.memory.hybrid import MemoryNamespace
from fsociety.reporting.renderers import ReportFinding, ReportFormat, build_report, render
from fsociety.security.authorization.models import AuthorizationContext, Operation, ScopeError
from fsociety.simulation.scenario import (
    Detection,
    DetectionObjective,
    Scenario,
    SimulationEngine,
    SyntheticEvent,
)
from redteam.api.auth import current_user, require_admin


class EngagementCreate(BaseModel):
    engagement_id: str = Field(min_length=2, max_length=128, pattern=r"^[A-Za-z0-9_.-]+$")
    targets: list[str] = Field(min_length=1, max_length=100)
    operations: list[Operation] = Field(min_length=1)
    hours: int = Field(default=24, ge=1, le=720)
    allowed_agents: list[str] = Field(default_factory=list, max_length=50)
    allowed_ports: list[int] = Field(default_factory=lambda: [443, 80], min_length=1, max_length=20)
    include_subdomains: bool = True


class EngagementOut(BaseModel):
    doc_id: str
    tenant_id: str
    engagement_id: str
    issuer: str
    issued_at: str
    not_before: str
    expires_at: str
    operations: list[str]
    targets: list[dict[str, Any]]
    allowed_ports: list[int]
    allowed_agents: list[str]
    signature: str
    digest: str


class RevokeRequest(BaseModel):
    reason: str = Field(min_length=3, max_length=500)


class OsintRequest(BaseModel):
    target: str = Field(min_length=1, max_length=253)
    adapters: list[str] = Field(default_factory=list, max_length=10)


class VulnerabilityRequest(BaseModel):
    product: str = Field(min_length=1, max_length=120)
    version: str = Field(min_length=1, max_length=80)


class SimulationRequest(BaseModel):
    techniques: list[str] = Field(min_length=1, max_length=50)
    detections: list[dict[str, Any]] = Field(default_factory=list, max_length=200)


class MemoryCreate(BaseModel):
    text: str = Field(min_length=1, max_length=100_000)
    namespace: MemoryNamespace = MemoryNamespace.INTELLIGENCE
    kind: str = Field(default="note", min_length=1, max_length=80)
    metadata: dict[str, Any] = Field(default_factory=dict)


class MitreCoverageRequest(BaseModel):
    catalog: dict[str, Any]
    techniques: list[str] = Field(default_factory=list, max_length=200)


class ReportFindingIn(BaseModel):
    finding_id: str
    asset: str
    title: str
    description: str
    severity: str
    state: str
    confidence: float = Field(ge=0.0, le=1.0)
    source: str
    evidence_ids: list[str] = Field(default_factory=list)
    impact: str = ""
    remediation: str = ""
    references: list[str] = Field(default_factory=list)
    simulated: bool = False


class ReportRequest(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    report_type: str = Field(default="technical", max_length=80)
    format: ReportFormat = ReportFormat.MARKDOWN
    findings: list[ReportFindingIn] = Field(default_factory=list, max_length=1000)
    include_evidence_annex: bool = False


class EvaluationCaseIn(BaseModel):
    case_id: str = Field(min_length=1, max_length=128)
    expected: Any
    actual: Any


class EvaluationRequest(BaseModel):
    cases: list[EvaluationCaseIn] = Field(min_length=1, max_length=500)


class IocCreate(BaseModel):
    value: str = Field(min_length=1, max_length=2048)
    source: str = Field(min_length=1, max_length=128)
    ioc_type: str | None = None
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    tlp: Tlp = Tlp.AMBER
    tags: list[str] = Field(default_factory=list, max_length=20)


def _platform(request: Request) -> PlatformServices:
    services = getattr(request.app.state, "platform", None)
    if services is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="platform services are not configured (set FSOCIETY_AUTHORIZATION_SECRET)",
        )
    return services


def _engagement_visible(
    services: PlatformServices, *, tenant_id: str, engagement_id: str
) -> bool:
    return bool(
        services.authorization.list_documents(
            tenant_id=tenant_id, engagement_id=engagement_id
        )
    )


def _require_engagement(
    services: PlatformServices, *, tenant_id: str, engagement_id: str
) -> None:
    if not _engagement_visible(services, tenant_id=tenant_id, engagement_id=engagement_id):
        raise HTTPException(status_code=404, detail="engagement no encontrado")


def _context(
    user: dict[str, Any],
    *,
    operation: Operation,
    engagement_id: str,
    target: str = "",
) -> AuthorizationContext:
    return AuthorizationContext.create(
        tenant_id=user["tenant_id"],
        engagement_id=engagement_id,
        principal_id=user["id"],
        operation=operation,
        target=target,
        permissions=("platform.read",) if user["role"] in {"admin", "user"} else (),
    )


def create_v2_router() -> APIRouter:
    router = APIRouter(prefix="/api/v2", tags=["platform-v2"])

    @router.get("/health")
    async def health(
        request: Request,
        _user: dict[str, Any] = Depends(current_user),
    ) -> dict[str, Any]:
        return _platform(request).health()

    @router.get("/engagements")
    async def list_engagements(
        request: Request,
        user: dict[str, Any] = Depends(current_user),
    ) -> list[dict[str, Any]]:
        services = _platform(request)
        return services.authorization.list_documents(tenant_id=user["tenant_id"])

    @router.post(
        "/engagements",
        response_model=EngagementOut,
        status_code=status.HTTP_201_CREATED,
    )
    async def create_engagement(
        payload: EngagementCreate,
        request: Request,
        admin: dict[str, Any] = Depends(require_admin),
    ) -> EngagementOut:
        services = _platform(request)
        try:
            document = services.authorization.issue_document(
                tenant_id=admin["tenant_id"],
                engagement_id=payload.engagement_id,
                issuer=admin["username"],
                operations=payload.operations,
                targets=payload.targets,
                duration=timedelta(hours=payload.hours),
                allowed_agents=payload.allowed_agents,
                allowed_ports=payload.allowed_ports,
                include_subdomains=payload.include_subdomains,
            )
        except (ScopeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        data = document.to_public_dict()
        return EngagementOut(
            doc_id=data["doc_id"],
            tenant_id=data["tenant_id"],
            engagement_id=data["engagement_id"],
            issuer=data["issuer"],
            issued_at=data["issued_at"],
            not_before=data["not_before"],
            expires_at=data["expires_at"],
            operations=data["operations"],
            targets=[
                {
                    "value": target["value"],
                    "kind": target["kind"],
                    "include_subdomains": target["include_subdomains"],
                }
                for target in data["targets"]
            ],
            allowed_ports=data["allowed_ports"],
            allowed_agents=data["allowed_agents"],
            signature=data["signature"],
            digest=data["digest"],
        )

    @router.post("/engagements/{engagement_id}/revoke")
    async def revoke_engagement(
        engagement_id: str,
        payload: RevokeRequest,
        request: Request,
        admin: dict[str, Any] = Depends(require_admin),
    ) -> dict[str, Any]:
        services = _platform(request)
        _require_engagement(
            services, tenant_id=admin["tenant_id"], engagement_id=engagement_id
        )
        services.authorization.revoke_engagement(
            engagement_id, actor=admin["username"], reason=payload.reason
        )
        return {"status": "revoked", "engagement_id": engagement_id}

    @router.get("/engagements/{engagement_id}/events")
    async def list_events(
        engagement_id: str,
        request: Request,
        user: dict[str, Any] = Depends(current_user),
        after_seq: int = Query(default=0, ge=0),
        limit: int = Query(default=200, ge=1, le=1000),
    ) -> list[dict[str, Any]]:
        services = _platform(request)
        if not _engagement_visible(
            services, tenant_id=user["tenant_id"], engagement_id=engagement_id
        ):
            raise HTTPException(status_code=404, detail="engagement no encontrado")
        context = _context(
            user,
            operation=Operation.REPORT_GENERATE,
            engagement_id=engagement_id,
        )
        services.authorization.check(context)
        events = services.event_store.read(
            engagement_id=engagement_id, after_seq=after_seq, limit=limit
        )
        return [event.to_dict() for event in events]

    @router.get("/engagements/{engagement_id}/evidence")
    async def list_evidence(
        engagement_id: str,
        request: Request,
        user: dict[str, Any] = Depends(current_user),
        state: FindingState | None = None,
        limit: int = Query(default=200, ge=1, le=1000),
    ) -> list[dict[str, Any]]:
        services = _platform(request)
        if not _engagement_visible(
            services, tenant_id=user["tenant_id"], engagement_id=engagement_id
        ):
            raise HTTPException(status_code=404, detail="engagement no encontrado")
        context = _context(
            user, operation=Operation.EVIDENCE_READ, engagement_id=engagement_id
        )
        services.authorization.check(context)
        records = services.evidence_store.list_evidence(
            engagement_id=engagement_id, state=state, limit=limit
        )
        return [record.to_dict() for record in records]

    @router.get("/evidence/{evidence_id}")
    async def get_evidence(
        evidence_id: str,
        request: Request,
        user: dict[str, Any] = Depends(current_user),
    ) -> dict[str, Any]:
        services = _platform(request)
        try:
            record = services.evidence_store.metadata(evidence_id)
        except Exception as exc:  # noqa: BLE001 - not found boundary
            raise HTTPException(status_code=404, detail="evidencia no encontrada") from exc
        if not _engagement_visible(
            services, tenant_id=user["tenant_id"], engagement_id=record.engagement_id
        ):
            raise HTTPException(status_code=404, detail="evidencia no encontrada")
        context = _context(
            user,
            operation=Operation.EVIDENCE_READ,
            engagement_id=record.engagement_id,
            target=evidence_id,
        )
        services.authorization.check(context)
        return services.evidence_store.read(
            evidence_id, actor=user["username"], purpose="api-v2"
        ).to_dict()


    @router.get("/engagements/{engagement_id}/attack-surface")
    async def attack_surface(
        engagement_id: str,
        request: Request,
        user: dict[str, Any] = Depends(current_user),
        limit: int = Query(default=500, ge=1, le=2000),
    ) -> list[dict[str, Any]]:
        services = _platform(request)
        if not _engagement_visible(
            services, tenant_id=user["tenant_id"], engagement_id=engagement_id
        ):
            raise HTTPException(status_code=404, detail="engagement no encontrado")
        services.authorization.check(
            _context(user, operation=Operation.REPORT_GENERATE, engagement_id=engagement_id)
        )
        assets = services.attack_surface.list_assets(
            tenant_id=user["tenant_id"], engagement_id=engagement_id
        )
        return [asset.to_dict() for asset in assets[:limit]]

    @router.get("/engagements/{engagement_id}/cti")
    async def cti(
        engagement_id: str,
        request: Request,
        user: dict[str, Any] = Depends(current_user),
        clearance: Tlp = Tlp.AMBER,
        limit: int = Query(default=200, ge=1, le=1000),
    ) -> list[dict[str, Any]]:
        services = _platform(request)
        if not _engagement_visible(
            services, tenant_id=user["tenant_id"], engagement_id=engagement_id
        ):
            raise HTTPException(status_code=404, detail="engagement no encontrado")
        services.authorization.check(
            _context(user, operation=Operation.EVIDENCE_READ, engagement_id=engagement_id)
        )
        return [
            ioc.to_dict()
            for ioc in services.cti.list(
                tenant_id=user["tenant_id"],
                engagement_id=engagement_id,
                clearance=clearance,
                limit=limit,
            )
        ]

    @router.post("/engagements/{engagement_id}/cti", status_code=201)
    async def add_cti(
        engagement_id: str,
        payload: IocCreate,
        request: Request,
        admin: dict[str, Any] = Depends(require_admin),
    ) -> dict[str, Any]:
        services = _platform(request)
        _require_engagement(
            services, tenant_id=admin["tenant_id"], engagement_id=engagement_id
        )
        try:
            ioc = Ioc.create(
                payload.value,
                source=payload.source,
                ioc_type=payload.ioc_type,
                confidence=payload.confidence,
                tlp=payload.tlp,
                tags=tuple(payload.tags),
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        stored = services.cti.add(
            tenant_id=admin["tenant_id"], engagement_id=engagement_id, ioc=ioc
        )
        return {"stored": stored, "ioc": ioc.to_dict()}


    @router.post("/engagements/{engagement_id}/osint")
    async def run_osint(
        engagement_id: str,
        payload: OsintRequest,
        request: Request,
        admin: dict[str, Any] = Depends(require_admin),
    ) -> dict[str, Any]:
        services = _platform(request)
        _require_engagement(
            services, tenant_id=admin["tenant_id"], engagement_id=engagement_id
        )
        context = _context(
            admin,
            operation=Operation.PASSIVE_OSINT,
            engagement_id=engagement_id,
            target=payload.target,
        )
        runtime = OsintExecutionContext(
            gateway=services.gateway,
            authorization=services.authorization,
            authorization_context=context,
            resolver=services.resolver,
        )
        try:
            report = await services.osint.collect(
                payload.target,
                context=runtime,
                adapter_names=payload.adapters or None,
            )
        except Exception as exc:  # noqa: BLE001 - API boundary
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return report.to_dict()

    @router.post("/engagements/{engagement_id}/vulnerabilities")
    async def correlate_vulnerabilities(
        engagement_id: str,
        payload: VulnerabilityRequest,
        request: Request,
        admin: dict[str, Any] = Depends(require_admin),
    ) -> list[dict[str, Any]]:
        services = _platform(request)
        _require_engagement(
            services, tenant_id=admin["tenant_id"], engagement_id=engagement_id
        )
        context = _context(
            admin,
            operation=Operation.PASSIVE_OSINT,
            engagement_id=engagement_id,
            target="services.nvd.nist.gov",
        )
        result = await NvdAdapter(services.gateway).fetch(
            keyword=f"{payload.product} {payload.version}", context=context
        )
        if result.errors and not result.records:
            raise HTTPException(status_code=502, detail="; ".join(result.errors))
        intel = VulnerabilityIntelligence(result.records)
        return [
            item.to_dict()
            for item in intel.correlate(
                product=payload.product, version=payload.version
            )
        ]


    @router.post("/engagements/{engagement_id}/simulation")
    async def run_simulation(
        engagement_id: str,
        payload: SimulationRequest,
        request: Request,
        admin: dict[str, Any] = Depends(require_admin),
    ) -> dict[str, Any]:
        services = _platform(request)
        _require_engagement(
            services, tenant_id=admin["tenant_id"], engagement_id=engagement_id
        )
        services.authorization.check(
            _context(admin, operation=Operation.SIMULATION_RUN, engagement_id=engagement_id)
        )
        events = tuple(
            SyntheticEvent(
                technique_id=technique,
                tactic="synthetic",
                description=f"Synthetic telemetry for {technique}",
            )
            for technique in payload.techniques
        )
        objectives = tuple(
            DetectionObjective(
                objective_id=f"OBJ-{index}",
                description=f"Detect {event.technique_id}",
                technique_ids=(event.technique_id,),
                event_ids=(event.event_id,),
            )
            for index, event in enumerate(events, start=1)
        )
        scenario = Scenario(
            scenario_id=f"sim-{engagement_id}",
            version="1.0.0",
            name="Defensive detection validation",
            description="Synthetic events generated by the v2 API",
            events=events,
            objectives=objectives,
        )
        detections = tuple(
            Detection(
                detection_id=str(item.get("detection_id", "det")),
                event_id=str(item.get("event_id", "")),
                technique_id=str(item.get("technique_id", "")),
                source=str(item.get("source", "siem")),
                matched=bool(item.get("matched", True)),
            )
            for item in payload.detections
        )
        return SimulationEngine().run(scenario, detections).to_dict()

    @router.post("/engagements/{engagement_id}/memory", status_code=201)
    async def add_memory(
        engagement_id: str,
        payload: MemoryCreate,
        request: Request,
        admin: dict[str, Any] = Depends(require_admin),
    ) -> dict[str, Any]:
        services = _platform(request)
        _require_engagement(
            services, tenant_id=admin["tenant_id"], engagement_id=engagement_id
        )
        record = services.memory.add(
            tenant_id=admin["tenant_id"],
            engagement_id=engagement_id,
            namespace=payload.namespace,
            kind=payload.kind,
            text=payload.text,
            metadata=payload.metadata,
        )
        return record.to_dict()

    @router.get("/engagements/{engagement_id}/memory")
    async def search_memory(
        engagement_id: str,
        request: Request,
        user: dict[str, Any] = Depends(current_user),
        q: str = Query(min_length=1, max_length=500),
        top_k: int = Query(default=5, ge=1, le=50),
    ) -> list[dict[str, Any]]:
        services = _platform(request)
        if not _engagement_visible(
            services, tenant_id=user["tenant_id"], engagement_id=engagement_id
        ):
            raise HTTPException(status_code=404, detail="engagement no encontrado")
        services.authorization.check(
            _context(user, operation=Operation.EVIDENCE_READ, engagement_id=engagement_id)
        )
        hits = services.memory.search(
            q,
            tenant_id=user["tenant_id"],
            engagement_id=engagement_id,
            top_k=top_k,
        )
        return [hit.to_dict() for hit in hits]


    @router.post("/mitre/coverage")
    async def mitre_coverage(
        payload: MitreCoverageRequest,
        request: Request,
        _admin: dict[str, Any] = Depends(require_admin),
    ) -> dict[str, Any]:
        try:
            catalog = MitreCatalog.from_dict(payload.catalog)
            report = CoverageAnalyzer(catalog).analyze(payload.techniques)
        except (ValueError, KeyError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return report.to_dict()

    @router.post("/engagements/{engagement_id}/reports")
    async def generate_report(
        engagement_id: str,
        payload: ReportRequest,
        request: Request,
        user: dict[str, Any] = Depends(current_user),
    ) -> Response:
        services = _platform(request)
        if not _engagement_visible(
            services, tenant_id=user["tenant_id"], engagement_id=engagement_id
        ):
            raise HTTPException(status_code=404, detail="engagement no encontrado")
        services.authorization.check(
            _context(user, operation=Operation.REPORT_GENERATE, engagement_id=engagement_id)
        )
        try:
            findings = tuple(ReportFinding(**item.model_dump()) for item in payload.findings)
            report = build_report(
                report_id=f"report-{engagement_id}",
                title=payload.title,
                engagement_id=engagement_id,
                tenant_id=user["tenant_id"],
                report_type=payload.report_type,
                findings=findings,
                evidence_manifest=(
                    services.evidence_store.manifest(engagement_id=engagement_id)
                    if payload.include_evidence_annex
                    else None
                ),
            )
            content = render(report, payload.format)
        except Exception as exc:  # noqa: BLE001 - report boundary
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        media_types = {
            ReportFormat.MARKDOWN: "text/markdown; charset=utf-8",
            ReportFormat.HTML: "text/html; charset=utf-8",
            ReportFormat.JSON: "application/json",
            ReportFormat.CSV: "text/csv; charset=utf-8",
            ReportFormat.PDF: "application/pdf",
        }
        body = content.encode("utf-8") if isinstance(content, str) else content
        return Response(content=body, media_type=media_types[payload.format])


    @router.post("/evaluation")
    async def run_evaluation(
        payload: EvaluationRequest,
        request: Request,
        _admin: dict[str, Any] = Depends(require_admin),
    ) -> dict[str, Any]:
        cases = [
            EvalCase(
                case_id=item.case_id,
                input={"actual": item.actual},
                expected=item.expected,
            )
            for item in payload.cases
        ]
        report = EvaluationLab().run(cases, lambda case: case.input["actual"])
        return report.to_dict()

    @router.get("/agents")
    async def agents(
        request: Request,
        _admin: dict[str, Any] = Depends(require_admin),
    ) -> list[dict[str, Any]]:
        return _platform(request).agents.list_manifests()

    @router.get("/policy/decisions")
    async def policy_decisions(
        request: Request,
        _admin: dict[str, Any] = Depends(require_admin),
        limit: int = Query(default=100, ge=1, le=1000),
    ) -> list[dict[str, Any]]:
        return _platform(request).audit_log.entries(
            category="authorization_decision", limit=limit
        )

    @router.get("/settings")
    async def settings(
        request: Request,
        _admin: dict[str, Any] = Depends(require_admin),
    ) -> dict[str, Any]:
        return _platform(request).settings.redacted()

    @router.get("/metrics")
    async def metrics(
        request: Request,
        _admin: dict[str, Any] = Depends(require_admin),
    ) -> dict[str, Any]:
        return _platform(request).metrics.snapshot()

    return router
