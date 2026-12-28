from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from pydantic import BaseModel, Field

from backend.app.models.finding import Severity
from backend.app.services.evaluators.deduplicator import TrackedFinding


class QuarterlyScheduleConfig(BaseModel):
    provider: str
    scope_id: str
    quarter_months: list[int] = Field(default_factory=lambda: [1, 4, 7, 10])
    grace_days: int = 7


class QuarterlyScheduleStatus(BaseModel):
    provider: str
    scope_id: str
    current_quarter: str
    next_scheduled_at: datetime
    last_run_id: str | None = None
    last_completed_at: datetime | None = None
    is_due: bool
    days_until_due: int


class HistoricalComparisonReport(BaseModel):
    provider: str
    scope_id: str
    baseline_run_id: str
    target_run_id: str
    newly_introduced: list[TrackedFinding] = Field(default_factory=list)
    resolved_since_baseline: list[TrackedFinding] = Field(default_factory=list)
    recurring_findings: list[TrackedFinding] = Field(default_factory=list)
    severity_delta: dict[str, int] = Field(default_factory=dict)
    asset_changes: list[AssetChange] = Field(default_factory=list)
    asset_change_counts: dict[str, int] = Field(
        default_factory=lambda: {"ADDED": 0, "REMOVED": 0, "CHANGED": 0}
    )


class AssetSnapshot(BaseModel):
    resource_id: str
    resource_type: str
    region: str | None = None
    attributes: dict[str, Any] = Field(default_factory=dict)


class AssetChange(BaseModel):
    change_type: Literal["ADDED", "REMOVED", "CHANGED"]
    resource_id: str
    resource_type: str
    region: str | None = None
    changed_fields: list[str] = Field(default_factory=list)


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def compute_quarterly_status(
    config: QuarterlyScheduleConfig,
    last_run_id: str | None = None,
    last_completed_at: datetime | None = None,
    now: datetime | None = None,
) -> QuarterlyScheduleStatus:
    ref = _ensure_utc(now or datetime.now(UTC))
    quarter_num = ((ref.month - 1) // 3) + 1
    current_quarter = f"Q{quarter_num} {ref.year}"

    months = sorted({m for m in config.quarter_months if 1 <= m <= 12}) or [1, 4, 7, 10]
    candidates: list[datetime] = []
    for year in (ref.year, ref.year + 1):
        for month in months:
            dt = datetime(year, month, 1, tzinfo=UTC)
            if dt >= ref:
                candidates.append(dt)

    next_scheduled = min(candidates) if candidates else datetime(ref.year + 1, 1, 1, tzinfo=UTC)

    # Most recent scheduled quarter start on or before ref
    past_candidates = [
        datetime(y, m, 1, tzinfo=UTC)
        for y in (ref.year - 1, ref.year)
        for m in months
        if datetime(y, m, 1, tzinfo=UTC) <= ref
    ]
    latest_quarter_start = max(past_candidates) if past_candidates else ref

    if last_completed_at is None:
        is_due = True
    else:
        last_utc = _ensure_utc(last_completed_at)
        is_due = last_utc < (latest_quarter_start + timedelta(days=config.grace_days))

    days_until_due = max(0, (next_scheduled - ref).days)

    return QuarterlyScheduleStatus(
        provider=config.provider.lower(),
        scope_id=config.scope_id,
        current_quarter=current_quarter,
        next_scheduled_at=next_scheduled,
        last_run_id=last_run_id,
        last_completed_at=_ensure_utc(last_completed_at) if last_completed_at else None,
        is_due=is_due,
        days_until_due=days_until_due,
    )


def compare_assessment_runs(
    provider: str,
    scope_id: str,
    baseline_run_id: str,
    target_run_id: str,
    baseline_active: list[TrackedFinding],
    target_active: list[TrackedFinding],
    baseline_assets: list[AssetSnapshot] | None = None,
    target_assets: list[AssetSnapshot] | None = None,
) -> HistoricalComparisonReport:
    base_map = {item.fingerprint: item for item in baseline_active}
    target_map = {item.fingerprint: item for item in target_active}

    newly_introduced = [
        item for fp, item in target_map.items() if fp not in base_map
    ]
    resolved_since_baseline = [
        item for fp, item in base_map.items() if fp not in target_map
    ]
    recurring_findings = [
        item for fp, item in target_map.items() if fp in base_map
    ]

    severity_delta: dict[str, int] = {}
    for sev in Severity:
        base_count = sum(1 for i in baseline_active if i.finding.severity == sev)
        target_count = sum(1 for i in target_active if i.finding.severity == sev)
        severity_delta[sev.value] = target_count - base_count

    base_assets = {
        (asset.resource_type, asset.resource_id): asset for asset in baseline_assets or []
    }
    target_assets_by_key = {
        (asset.resource_type, asset.resource_id): asset for asset in target_assets or []
    }
    asset_changes: list[AssetChange] = []
    for key in sorted(target_assets_by_key.keys() - base_assets.keys()):
        asset = target_assets_by_key[key]
        asset_changes.append(
            AssetChange(
                change_type="ADDED",
                resource_id=asset.resource_id,
                resource_type=asset.resource_type,
                region=asset.region,
            )
        )
    for key in sorted(base_assets.keys() - target_assets_by_key.keys()):
        asset = base_assets[key]
        asset_changes.append(
            AssetChange(
                change_type="REMOVED",
                resource_id=asset.resource_id,
                resource_type=asset.resource_type,
                region=asset.region,
            )
        )
    for key in sorted(base_assets.keys() & target_assets_by_key.keys()):
        baseline_asset = base_assets[key]
        target_asset = target_assets_by_key[key]
        changed_fields: list[str] = []
        if baseline_asset.region != target_asset.region:
            changed_fields.append("region")
        missing = object()
        for attribute in sorted(set(baseline_asset.attributes) | set(target_asset.attributes)):
            if baseline_asset.attributes.get(attribute, missing) != target_asset.attributes.get(
                attribute, missing
            ):
                changed_fields.append(f"attributes.{attribute}")
        if changed_fields:
            asset_changes.append(
                AssetChange(
                    change_type="CHANGED",
                    resource_id=target_asset.resource_id,
                    resource_type=target_asset.resource_type,
                    region=target_asset.region,
                    changed_fields=changed_fields,
                )
            )
    asset_changes.sort(key=lambda item: (item.change_type, item.resource_type, item.resource_id))
    asset_change_counts = {
        change_type: sum(1 for change in asset_changes if change.change_type == change_type)
        for change_type in ("ADDED", "REMOVED", "CHANGED")
    }

    return HistoricalComparisonReport(
        provider=provider.lower(),
        scope_id=scope_id,
        baseline_run_id=baseline_run_id,
        target_run_id=target_run_id,
        newly_introduced=newly_introduced,
        resolved_since_baseline=resolved_since_baseline,
        recurring_findings=recurring_findings,
        severity_delta=severity_delta,
        asset_changes=asset_changes,
        asset_change_counts=asset_change_counts,
    )
