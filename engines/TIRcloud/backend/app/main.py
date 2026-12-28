from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.app.api.routes.assessments import router as assessments_router
from backend.app.core.database import init_db
from backend.app.core.security import get_current_principal
from backend.app.models.finding import AssessmentStatus, Finding, Severity


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield


app = FastAPI(title="TIRcloud API", version="0.2.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(
    assessments_router,
    dependencies=[Depends(get_current_principal)],
)


@app.get("/health")
def health_check() -> dict[str, str]:
    return {"status": "ok", "service": "tircloud"}


@app.get("/api/v1/sample-finding", response_model=Finding)
def sample_finding() -> Finding:
    return Finding(
        finding_id="fnd-sample-001",
        rule_id="AWS-S3-PUBLIC-READ",
        rule_version="1.0.0",
        provider="aws",
        scope_id="123456789012",
        resource_id="arn:aws:s3:::example-bucket",
        title="S3 bucket allows public read access",
        status=AssessmentStatus.FAIL,
        severity=Severity.HIGH,
        confidence="CONFIRMED",
        evidence={"public_access_block": False},
        remediation="Enable S3 Block Public Access and review bucket policy.",
    )
