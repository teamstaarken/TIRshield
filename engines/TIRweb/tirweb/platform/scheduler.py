"""Assessment Scheduling & Execution Window Controller with Production Guardrails."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx

from ..core.safety import EngagementMetadata, EnvironmentTier, SafetyGuard
from ..dispatcher import ToolDispatcher
from ..models import AppProfile, AssessmentMode, AuthContext, TIRWebChecklist
from ..orchestrator import run_audit_pipeline
from ..probes import ScanContext
from .db import TIRwebDatabase


def is_within_window(now_utc: datetime, window_start: str, window_end: str) -> bool:
    """Return True if current UTC HH:MM falls within [window_start, window_end]."""
    try:
        sh, sm = (int(x) for x in window_start.split(":", 1))
        eh, em = (int(x) for x in window_end.split(":", 1))
    except ValueError:
        return True

    cur_mins = now_utc.hour * 60 + now_utc.minute
    start_mins = sh * 60 + sm
    end_mins = eh * 60 + em
    if start_mins <= end_mins:
        return start_mins <= cur_mins <= end_mins
    return cur_mins >= start_mins or cur_mins <= end_mins


def is_schedule_due(schedule: dict[str, Any], now_utc: datetime | None = None) -> bool:
    """Evaluate enabled status, execution window, and interval elapsed since last run."""
    if not schedule.get("enabled", 1):
        return False
    now = now_utc or datetime.now(UTC)
    if not is_within_window(now, str(schedule.get("window_start", "00:00")), str(schedule.get("window_end", "23:59"))):
        return False

    last_run = str(schedule.get("last_run_at") or "").strip()
    if not last_run:
        return True
    try:
        last_dt = datetime.fromisoformat(last_run)
        if last_dt.tzinfo is None:
            last_dt = last_dt.replace(tzinfo=UTC)
    except ValueError:
        return True

    interval = timedelta(minutes=int(schedule.get("interval_minutes", 1440)))
    return (now - last_dt) >= interval


async def _deliver_webhook_notification(webhook_url: str, event_payload: dict[str, Any]) -> bool:
    """Best-effort JSON webhook delivery for schedule outcomes."""
    if not webhook_url or not webhook_url.startswith(("http://", "https://")):
        return False
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.post(webhook_url, json=event_payload)
            return 200 <= resp.status_code < 300
    except httpx.HTTPError:
        return False


async def run_due_schedules(
    db: TIRwebDatabase,
    *,
    now_utc: datetime | None = None,
    force: bool = False,
) -> list[dict[str, Any]]:
    """Execute all due (or forced) scheduled assessments while enforcing production guardrails."""
    now = now_utc or datetime.now(UTC)
    schedules = db.list_schedules()
    outcomes: list[dict[str, Any]] = []

    for sched in schedules:
        if not force and not is_schedule_due(sched, now_utc=now):
            continue

        sched_id = int(sched["id"])
        started_at = datetime.now(UTC).isoformat()
        env_raw = str(sched.get("environment", "staging")).lower()
        env_norm: EnvironmentTier = (
            env_raw if env_raw in {"development", "testing", "staging", "production"} else "staging"  # type: ignore[assignment]
        )
        req_mode = AssessmentMode(str(sched.get("assessment_mode", "safe_active")))
        confirm_auth = bool(sched.get("confirm_authorized", 0))

        # Prevent unintended recurring active/comprehensive scans on production without authorization
        if env_norm == "production" and not confirm_auth:
            finished_at = datetime.now(UTC).isoformat()
            msg = "Blocked recurring production schedule: confirm_authorized is False."
            db.record_schedule_run(
                sched_id,
                started_at=started_at,
                finished_at=finished_at,
                status="BLOCKED_PROD_GUARD",
                notes=msg,
            )
            outcome_entry = {"schedule": sched["name"], "status": "BLOCKED_PROD_GUARD", "notes": msg}
            if sched.get("notify_webhook"):
                await _deliver_webhook_notification(str(sched["notify_webhook"]), outcome_entry)
            outcomes.append(outcome_entry)
            continue

        guard = SafetyGuard(
            engagement=EngagementMetadata(
                engagement_id=f"SCHED-{sched_id}",
                authorized_operator="TIRweb Scheduler",
                environment=env_norm,
                authorization_confirmed=confirm_auth,
                target=str(sched["target"]),
                assessment_mode=req_mode.value,
            )
        )
        effective_mode, _ = guard.enforce_mode_policy(req_mode)

        checklist = TIRWebChecklist.from_yaml(Path(str(sched["checklist"])))
        profile = AppProfile(str(sched.get("profile", "core")))
        selected = checklist.filter_checks(profile=profile, include_core=True)

        dispatcher = ToolDispatcher(concurrency=4)
        await dispatcher.initialize_dynamic_bindings()
        ctx = ScanContext(
            primary_auth=AuthContext(),
            assessment_mode=effective_mode,
            safety_guard=guard,
        )

        try:
            results = await asyncio.wait_for(
                run_audit_pipeline(
                    dispatcher=dispatcher,
                    target=str(sched["target"]),
                    selected=selected,
                    scan_ctx=ctx,
                ),
                timeout=300,
            )
            conclusive = sum(1 for r in results if r.conclusive)
            payload = {
                "tool": checklist.tool_suite,
                "schema_version": checklist.schema_version,
                "target": str(sched["target"]),
                "profile": profile.value,
                "assessment_mode": effective_mode.value,
                "summary": {
                    "total": len(results),
                    "conclusively_assessed": conclusive,
                    "atomic_findings_total": sum(len(r.findings) for r in results),
                    "fail": sum(1 for r in results if r.status == "FAIL"),
                },
                "results": [r.model_dump() for r in results],
            }
            saved = db.save_assessment(
                payload,
                client_name=str(sched["name"]),
                environment=env_norm,
                operator="TIRweb Scheduler",
                engagement_id=f"SCHED-{sched_id}",
            )
            finished_at = datetime.now(UTC).isoformat()
            db.record_schedule_run(
                sched_id,
                started_at=started_at,
                finished_at=finished_at,
                status="COMPLETED",
                assessment_id=int(saved["assessment_id"]),
                notes=f"Saved assessment #{saved['assessment_id']} ({saved['deduplicated_findings']} finding(s)).",
            )
            outcome_entry = {
                "schedule": sched["name"],
                "status": "COMPLETED",
                "assessment_id": saved["assessment_id"],
            }
            if sched.get("notify_webhook"):
                await _deliver_webhook_notification(str(sched["notify_webhook"]), outcome_entry)
            outcomes.append(outcome_entry)
        except Exception as exc:  # noqa: BLE001
            finished_at = datetime.now(UTC).isoformat()
            db.record_schedule_run(
                sched_id,
                started_at=started_at,
                finished_at=finished_at,
                status="ERROR",
                notes=str(exc),
            )
            outcome_entry = {"schedule": sched["name"], "status": "ERROR", "notes": str(exc)}
            if sched.get("notify_webhook"):
                await _deliver_webhook_notification(str(sched["notify_webhook"]), outcome_entry)
            outcomes.append(outcome_entry)

    return outcomes
