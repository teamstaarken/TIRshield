from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import JSON, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.app.core.database import Base


def utcnow() -> datetime:
    return datetime.now(UTC)


class AssessmentRunRecord(Base):
    __tablename__ = "assessment_runs"

    run_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    provider: Mapped[str] = mapped_column(String(32), index=True)
    scope_id: Mapped[str] = mapped_column(String(128), index=True)
    status: Mapped[str] = mapped_column(String(32), default="COMPLETED")
    coverage_percentage: Mapped[float] = mapped_column(Float, default=100.0)
    evaluated_rules: Mapped[list[str]] = mapped_column(JSON, default=list)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    completed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    snapshots: Mapped[list[ResourceSnapshotRecord]] = relationship(
        back_populates="run", cascade="all, delete-orphan"
    )
    findings: Mapped[list[FindingRecord]] = relationship(
        back_populates="run", cascade="all, delete-orphan"
    )
    controls: Mapped[list[ControlResultRecord]] = relationship(
        back_populates="run", cascade="all, delete-orphan"
    )


class ResourceSnapshotRecord(Base):
    __tablename__ = "resource_snapshots"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    run_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assessment_runs.run_id", ondelete="CASCADE"), index=True
    )
    provider: Mapped[str] = mapped_column(String(32))
    scope_id: Mapped[str] = mapped_column(String(128))
    resource_type: Mapped[str] = mapped_column(String(64), index=True)
    resource_id: Mapped[str] = mapped_column(String(512), index=True)
    region: Mapped[str | None] = mapped_column(String(64), nullable=True)
    attributes: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    captured_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    run: Mapped[AssessmentRunRecord] = relationship(back_populates="snapshots")


class FindingRecord(Base):
    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    run_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assessment_runs.run_id", ondelete="CASCADE"), index=True
    )
    finding_id: Mapped[str] = mapped_column(String(64), index=True)
    fingerprint: Mapped[str] = mapped_column(String(128), index=True)
    lifecycle_state: Mapped[str] = mapped_column(String(32), index=True)
    rule_id: Mapped[str] = mapped_column(String(64), index=True)
    rule_version: Mapped[str] = mapped_column(String(32), default="1.0.0")
    provider: Mapped[str] = mapped_column(String(32), index=True)
    scope_id: Mapped[str] = mapped_column(String(128), index=True)
    resource_id: Mapped[str] = mapped_column(String(512))
    title: Mapped[str] = mapped_column(String(256))
    status: Mapped[str] = mapped_column(String(32), index=True)
    severity: Mapped[str] = mapped_column(String(32), index=True)
    confidence: Mapped[str] = mapped_column(String(32), default="CONFIRMED")
    evidence: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    remediation: Mapped[str] = mapped_column(Text, default="")
    exception_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    occurrences: Mapped[int] = mapped_column(Integer, default=1)

    run: Mapped[AssessmentRunRecord] = relationship(back_populates="findings")


class ExceptionRecord(Base):
    __tablename__ = "exceptions"

    exception_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    fingerprint: Mapped[str] = mapped_column(String(128), index=True)
    provider: Mapped[str] = mapped_column(String(32), index=True)
    scope_id: Mapped[str] = mapped_column(String(128), index=True)
    reason: Mapped[str] = mapped_column(Text)
    approved_by: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ControlResultRecord(Base):
    __tablename__ = "control_results"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    run_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assessment_runs.run_id", ondelete="CASCADE"), index=True
    )
    framework: Mapped[str] = mapped_column(String(128), index=True)
    framework_version: Mapped[str] = mapped_column(String(32))
    control_id: Mapped[str] = mapped_column(String(64), index=True)
    control_title: Mapped[str] = mapped_column(String(512))
    status: Mapped[str] = mapped_column(String(32), index=True)
    mapped_rules: Mapped[list[str]] = mapped_column(JSON, default=list)
    finding_ids: Mapped[list[str]] = mapped_column(JSON, default=list)

    run: Mapped[AssessmentRunRecord] = relationship(back_populates="controls")


class EngagementRecord(Base):
    __tablename__ = "engagements"

    engagement_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    client_name: Mapped[str] = mapped_column(String(128))
    provider: Mapped[str] = mapped_column(String(32), index=True)
    scope_id: Mapped[str] = mapped_column(String(128), index=True)
    authorized_regions: Mapped[list[str]] = mapped_column(JSON)
    included_resource_types: Mapped[list[str]] = mapped_column(JSON)
    excluded_resource_types: Mapped[list[str]] = mapped_column(JSON, default=list)
    assessment_mode: Mapped[str] = mapped_column(String(32), default="PASSIVE")
    test_window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    test_window_end: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    authorization_reference: Mapped[str] = mapped_column(String(256))
    authorization_valid_until: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    authorized_by: Mapped[str] = mapped_column(String(128))
    assessor: Mapped[str] = mapped_column(String(128))
    emergency_contact: Mapped[str] = mapped_column(String(256))
    status: Mapped[str] = mapped_column(String(32), default="PENDING", index=True)
    created_by: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    approved_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class EngagementRunLinkRecord(Base):
    __tablename__ = "engagement_run_links"

    run_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("assessment_runs.run_id", ondelete="CASCADE"),
        primary_key=True,
    )
    engagement_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("engagements.engagement_id", ondelete="RESTRICT"),
        index=True,
    )
    linked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
