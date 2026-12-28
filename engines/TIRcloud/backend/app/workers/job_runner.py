from __future__ import annotations

import threading
import uuid
from datetime import UTC, datetime
from enum import Enum

from pydantic import BaseModel, Field

from backend.app.core.database import SessionLocal
from backend.app.models.db_models import AssessmentRunRecord
from backend.app.services.evaluators.base import ResourceRecord


class JobStatus(str, Enum):
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"


class AssessmentJob(BaseModel):
    job_id: str
    run_id: str
    provider: str
    scope_id: str
    status: JobStatus = JobStatus.PENDING
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    started_at: datetime | None = None
    completed_at: datetime | None = None
    error_message: str | None = None


class BackgroundJobRunner:
    """In-process background job runner for queued assessment executions."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._jobs: dict[str, AssessmentJob] = {}
        self._threads: list[threading.Thread] = []

    def submit_run_job(
        self,
        provider: str,
        scope_id: str,
        granted_permissions: list[str],
        coverage_percentage: float,
        resources: list[ResourceRecord],
        run_id: str | None = None,
        session_factory=SessionLocal,
    ) -> AssessmentJob:
        from backend.app.api.routes.assessments import _persist_evaluation

        job_id = f"job-{uuid.uuid4().hex[:12]}"
        resolved_run_id = run_id or f"run-{uuid.uuid4().hex[:12]}"
        job = AssessmentJob(
            job_id=job_id,
            run_id=resolved_run_id,
            provider=provider.lower(),
            scope_id=scope_id,
            status=JobStatus.PENDING,
        )
        with self._lock:
            self._jobs[job_id] = job

        def _execute() -> None:
            with self._lock:
                job.status = JobStatus.RUNNING
                job.started_at = datetime.now(UTC)

            try:
                with session_factory() as db:
                    if db.get(AssessmentRunRecord, resolved_run_id) is None:
                        _persist_evaluation(
                            db=db,
                            run_id=resolved_run_id,
                            provider=provider.lower(),
                            scope_id=scope_id,
                            granted_permissions=set(granted_permissions),
                            coverage_percentage=coverage_percentage,
                            resources=resources,
                        )
                with self._lock:
                    job.status = JobStatus.COMPLETED
                    job.completed_at = datetime.now(UTC)
            except Exception as exc:  # noqa: BLE001
                with self._lock:
                    job.status = JobStatus.FAILED
                    job.error_message = str(exc)
                    job.completed_at = datetime.now(UTC)

        worker = threading.Thread(target=_execute, name=f"tircloud-{job_id}", daemon=True)
        with self._lock:
            self._threads.append(worker)
        worker.start()
        return job

    def get_job(self, job_id: str) -> AssessmentJob | None:
        with self._lock:
            current = self._jobs.get(job_id)
            return current.model_copy() if current else None

    def list_jobs(self) -> list[AssessmentJob]:
        with self._lock:
            return [j.model_copy() for j in self._jobs.values()]

    def wait_for_job(self, job_id: str, timeout: float = 5.0) -> AssessmentJob | None:
        deadline = datetime.now(UTC).timestamp() + timeout
        while datetime.now(UTC).timestamp() < deadline:
            job = self.get_job(job_id)
            if job is None:
                return None
            if job.status in {JobStatus.COMPLETED, JobStatus.FAILED}:
                return job
            threading.Event().wait(0.05)
        return self.get_job(job_id)


job_runner = BackgroundJobRunner()
