"""FastAPI REST API with RBAC API-key authentication & security headers (M20)."""

from __future__ import annotations

import secrets
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from tirinfra import __version__
from tirinfra.analysis.drift import compare_snapshots, detect_shadow_infrastructure
from tirinfra.analysis.remediation import RemediationManager
from tirinfra.analysis.segmentation import analyze_segmentation
from tirinfra.core.audit import AuditLogger
from tirinfra.core.config import STATIC_DIR, RuntimePaths, get_runtime_paths
from tirinfra.core.db import Database
from tirinfra.core.enums import ExecutionProfile, FindingStatus, UserRole
from tirinfra.core.security import sha256_text, validate_identifier
from tirinfra.engine.orchestrator import run_assessment
from tirinfra.importers.segmentation_policy import default_segmentation_policy
from tirinfra.intel.store import IntelStore

_ROLE_RANK = {
    UserRole.VIEWER.value: 1,
    UserRole.ANALYST.value: 2,
    UserRole.LEAD.value: 3,
    UserRole.ADMIN.value: 4,
}


class RetestRequest(BaseModel):
    status: FindingStatus
    comment: str = ""
    owner: str | None = None
    target_date: str | None = None
    exception_expires_at: str | None = None


class RunAssessmentRequest(BaseModel):
    profile: ExecutionProfile = ExecutionProfile.PASSIVE
    device_type: str | None = None


class ApiKeyCreateResult(BaseModel):
    key_id: str
    role: str
    owner: str
    api_key: str


def provision_api_key(db: Database, role: UserRole, owner: str) -> ApiKeyCreateResult:
    """Create and persist only the SHA-256 hash of a new scoped API key."""
    raw_key = f"tir_{secrets.token_urlsafe(24)}"
    key_id = f"KEY-{sha256_text(raw_key)[:8].upper()}"
    db.create_api_key(key_id, sha256_text(raw_key), role.value, owner)
    return ApiKeyCreateResult(key_id=key_id, role=role.value, owner=owner, api_key=raw_key)


def create_app(
    home_dir: str | None = None,
    *,
    require_auth_for_reads: bool = False,
) -> FastAPI:
    paths: RuntimePaths = get_runtime_paths(home_dir)
    db = Database(paths.db_path)

    app = FastAPI(
        title="TIRinfra API",
        version=__version__,
        description="Offline-first infrastructure security assessment API by Staarken InfoSec.",
    )

    @app.middleware("http")
    async def add_security_headers(request: Any, call_next: Any) -> Any:
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'"
        )
        return response

    def _resolve_principal(x_api_key: str | None, min_role: UserRole, *, required: bool) -> dict[str, Any]:
        if not x_api_key:
            if required:
                raise HTTPException(status_code=401, detail="API key required (X-API-Key header).")
            return {"key_id": "local-viewer", "role": UserRole.VIEWER.value, "owner": "loopback"}
        record = db.lookup_api_key(sha256_text(x_api_key))
        if not record:
            raise HTTPException(status_code=401, detail="Invalid or revoked API key.")
        if _ROLE_RANK.get(str(record["role"]), 0) < _ROLE_RANK[min_role.value]:
            raise HTTPException(status_code=403, detail=f"Insufficient role; requires {min_role.value}.")
        return record

    def read_auth(x_api_key: str | None = Header(default=None)) -> dict[str, Any]:
        return _resolve_principal(x_api_key, UserRole.VIEWER, required=require_auth_for_reads)

    def analyst_auth(x_api_key: str | None = Header(default=None)) -> dict[str, Any]:
        return _resolve_principal(x_api_key, UserRole.ANALYST, required=True)

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        ok, count, msg = AuditLogger(db).verify_chain()
        return {
            "status": "ok",
            "version": __version__,
            "db_integrity": db.integrity_check(),
            "audit_chain_intact": ok,
            "audit_events": count,
            "audit_message": msg,
        }

    @app.get("/api/engagements")
    def list_engagements(_: dict[str, Any] = Depends(read_auth)) -> list[dict[str, Any]]:
        return [e.model_dump(mode="json") for e in db.list_engagements()]

    @app.get("/api/engagements/{engagement_id}/dashboard")
    def engagement_dashboard(engagement_id: str, _: dict[str, Any] = Depends(read_auth)) -> dict[str, Any]:
        validate_identifier(engagement_id, "engagement_id")
        eng = db.get_engagement(engagement_id)
        if not eng:
            raise HTTPException(status_code=404, detail="Engagement not found.")
        assets = db.list_assets(engagement_id)
        findings = db.list_findings(engagement_id)
        violations = db.list_segmentation_violations(engagement_id)
        paths_list = db.list_attack_paths(engagement_id)
        rem = RemediationManager(db).summarize(engagement_id)
        flows = db.list_flows(engagement_id)
        seg = analyze_segmentation(assets, flows, default_segmentation_policy())
        shadows = detect_shadow_infrastructure(assets)

        by_sev: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in findings:
            by_sev[f.severity.value] = by_sev.get(f.severity.value, 0) + 1
        by_cat: dict[str, int] = {}
        by_vlan: dict[str, int] = {}
        for a in assets:
            by_cat[a.device_category.value] = by_cat.get(a.device_category.value, 0) + 1
            vk = a.vlan or "UNASSIGNED"
            by_vlan[vk] = by_vlan.get(vk, 0) + 1

        mgmt_ports = {22, 23, 80, 161, 443, 623, 3389, 4370, 4444, 5900, 8000, 8006, 8443, 10443, 37777}
        exposed_mgmt = sum(1 for a in assets if any(s.port in mgmt_ports for s in a.services))
        insecure_proto = sum(1 for f in findings if f.category == "protocol")
        snaps = db.list_snapshots(engagement_id)
        drift_summary = None
        if len(snaps) >= 2:
            prev = db.get_snapshot(snaps[1]["snapshot_id"])
            curr = db.get_snapshot(snaps[0]["snapshot_id"])
            if prev and curr:
                drift_summary = compare_snapshots(prev, curr).to_dict()

        return {
            "engagement": eng.model_dump(mode="json"),
            "kpis": {
                "total_assets": len(assets),
                "total_findings": len(findings),
                "by_severity": by_sev,
                "kev_count": sum(1 for f in findings if f.kev_listed),
                "exposed_mgmt_assets": exposed_mgmt,
                "insecure_protocol_findings": insecure_proto,
                "segmentation_gaps": len(violations),
                "attack_paths": len(paths_list),
                "shadow_alerts": len(shadows),
                "ot_protected": sum(1 for a in assets if a.ot_protected),
            },
            "by_category": by_cat,
            "by_vlan": by_vlan,
            "zone_matrix": seg.zone_matrix,
            "recommended_acls": seg.recommended_acls,
            "remediation": rem,
            "drift": drift_summary,
            "intel": IntelStore(paths, db).status(),
            "snapshots": snaps,
        }

    @app.get("/api/engagements/{engagement_id}/assets")
    def list_assets(
        engagement_id: str,
        category: str | None = Query(default=None),
        vlan: str | None = Query(default=None),
        _: dict[str, Any] = Depends(read_auth),
    ) -> list[dict[str, Any]]:
        validate_identifier(engagement_id, "engagement_id")
        return [
            a.model_dump(mode="json")
            for a in db.list_assets(engagement_id, device_category=category, vlan=vlan)
        ]

    @app.get("/api/engagements/{engagement_id}/findings")
    def list_findings(
        engagement_id: str,
        severity: str | None = Query(default=None),
        status: str | None = Query(default=None),
        _: dict[str, Any] = Depends(read_auth),
    ) -> list[dict[str, Any]]:
        validate_identifier(engagement_id, "engagement_id")
        return [
            f.model_dump(mode="json")
            for f in db.list_findings(engagement_id, severity=severity, status=status)
        ]

    @app.get("/api/engagements/{engagement_id}/segmentation")
    def get_segmentation(engagement_id: str, _: dict[str, Any] = Depends(read_auth)) -> dict[str, Any]:
        validate_identifier(engagement_id, "engagement_id")
        assets = db.list_assets(engagement_id)
        flows = db.list_flows(engagement_id)
        seg = analyze_segmentation(assets, flows, default_segmentation_policy())
        return {
            "vlan_exposure_matrix": seg.vlan_exposure_matrix,
            "inter_vlan_matrix": seg.inter_vlan_matrix,
            "zone_matrix": seg.zone_matrix,
            "violations": [v.model_dump(mode="json") for v in seg.violations],
            "recommended_acls": seg.recommended_acls,
            "critical_exposures": seg.critical_exposures,
        }

    @app.get("/api/engagements/{engagement_id}/attack-paths")
    def get_attack_paths(engagement_id: str, _: dict[str, Any] = Depends(read_auth)) -> list[dict[str, Any]]:
        validate_identifier(engagement_id, "engagement_id")
        return [p.model_dump(mode="json") for p in db.list_attack_paths(engagement_id)]

    @app.get("/api/engagements/{engagement_id}/topology")
    def get_topology(engagement_id: str, _: dict[str, Any] = Depends(read_auth)) -> dict[str, Any]:
        validate_identifier(engagement_id, "engagement_id")
        assets = db.list_assets(engagement_id)
        violations = db.list_segmentation_violations(engagement_id)
        by_ip = {a.ip: a.asset_id for a in assets}
        nodes = [
            {
                "id": a.asset_id,
                "label": a.hostname or a.ip,
                "ip": a.ip,
                "category": a.device_category.value,
                "zone": a.zone.value,
                "vlan": a.vlan or "—",
                "risk_score": a.risk_score,
                "risk_rating": a.risk_rating.value,
                "ot_protected": a.ot_protected,
            }
            for a in assets
        ]
        edges = [
            {
                "src": by_ip[v.src_ip],
                "dst": by_ip[v.dst_ip],
                "port": v.dst_port,
                "severity": v.severity.value,
                "rule_id": v.rule_id,
            }
            for v in violations
            if v.src_ip in by_ip and v.dst_ip in by_ip
        ]
        return {"nodes": nodes, "edges": edges}

    @app.get("/api/engagements/{engagement_id}/skipped-checks")
    def get_skipped_checks(engagement_id: str, _: dict[str, Any] = Depends(read_auth)) -> list[dict[str, Any]]:
        validate_identifier(engagement_id, "engagement_id")
        return [
            e.model_dump(mode="json")
            for e in db.list_check_executions(engagement_id, limit=500)
            if e.outcome == "skipped"
        ]

    @app.post("/api/engagements/{engagement_id}/assess")
    def trigger_assessment(
        engagement_id: str,
        body: RunAssessmentRequest,
        principal: dict[str, Any] = Depends(analyst_auth),
    ) -> dict[str, Any]:
        validate_identifier(engagement_id, "engagement_id")
        if body.profile != ExecutionProfile.PASSIVE:
            raise HTTPException(
                status_code=403,
                detail="API triggers allow passive profile only; active modes require CLI with validated scope.yaml.",
            )
        summary = run_assessment(
            db,
            paths,
            engagement_id,
            profile=ExecutionProfile.PASSIVE,
            device_type_filter=body.device_type,
        )
        AuditLogger(db).record(
            "api.assess",
            engagement_id=engagement_id,
            actor=str(principal["owner"]),
            details={"run_id": summary.run_id, "findings": summary.findings_total},
        )
        return {
            "run_id": summary.run_id,
            "assets_assessed": summary.assets_assessed,
            "findings_total": summary.findings_total,
            "by_severity": summary.by_severity,
            "snapshot_id": summary.snapshot_id,
        }

    @app.patch("/api/findings/{finding_id}/retest")
    def update_finding_status(
        finding_id: str,
        body: RetestRequest,
        principal: dict[str, Any] = Depends(analyst_auth),
    ) -> dict[str, Any]:
        validate_identifier(finding_id, "finding_id")
        try:
            updated = RemediationManager(db).transition(
                finding_id,
                body.status,
                actor=str(principal["owner"]),
                comment=body.comment,
                owner=body.owner,
                target_date=body.target_date,
                exception_expires_at=body.exception_expires_at,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        AuditLogger(db).record(
            "api.retest",
            engagement_id=updated.engagement_id,
            target=finding_id,
            actor=str(principal["owner"]),
            details={"new_status": body.status.value},
        )
        return updated.model_dump(mode="json")

    @app.get("/api/intel/status")
    def intel_status(_: dict[str, Any] = Depends(read_auth)) -> dict[str, Any]:
        return IntelStore(paths, db).status()

    @app.get("/api/audit")
    def get_audit(limit: int = Query(default=100, le=500), _: dict[str, Any] = Depends(read_auth)) -> list[dict[str, Any]]:
        return [e.model_dump(mode="json") for e in db.list_audit_events(limit=limit)]

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/")
    def index() -> FileResponse:
        return FileResponse(str(STATIC_DIR / "index.html"))

    return app
