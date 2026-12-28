"""Scheduled re-scan & diff alerting engine for SIIG monitoring."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx

from siig.config import SIIGSettings, get_settings
from siig.normalizer import async_build_target_input
from siig.orchestrator import run_scan
from siig.schemas import Finding, MonitorAlert, MonitorConfig, MonitorRunResult, ScanReport, utc_now


def _finding_fingerprint(finding: Finding) -> str:
    """Stable identifier for diffing findings across two scans of the same target."""
    if finding.url:
        return f"{finding.entity_type}|{finding.source_tool}|{finding.platform.lower()}|{finding.url.lower()}"
    key_hint = (
        finding.metadata.get("lookalike_domain")
        or finding.metadata.get("ip")
        or finding.metadata.get("title")
        or finding.metadata.get("cin")
        or finding.metadata.get("gstin")
        or ""
    )
    return f"{finding.entity_type}|{finding.source_tool}|{finding.platform.lower()}|{str(key_hint).lower()}"


def _classify_alert(finding: Finding) -> tuple[str, str, str]:
    """Map a new positive Finding to (category, severity, title)."""
    kind = str(finding.metadata.get("kind") or "")
    if kind == "lookalike_domain" or finding.platform == "Lookalike Domain (Active DNS)":
        dom = str(finding.metadata.get("lookalike_domain") or finding.url or finding.platform)
        risk = str(finding.metadata.get("phishing_risk") or "medium")
        return ("lookalike_domain", "high" if risk == "high" else "medium", f"New lookalike domain active: {dom}")

    if (
        kind in {"commit_leak_clue", "code_leak_clue"}
        or finding.platform == "Have I Been Pwned"
        or (kind == "archive_endpoints" and finding.metadata.get("interesting_files"))
    ):
        title = str(finding.metadata.get("repository") or finding.metadata.get("title") or finding.platform)
        return ("leak_or_code", "high", f"New leak/code exposure on {finding.platform}: {title}")

    if finding.entity_type == "service":
        ip = str(finding.metadata.get("ip") or finding.url or "")
        return ("attack_surface", "medium", f"New exposed service on {finding.platform} ({ip})")

    if finding.entity_type in {"news", "regulatory"}:
        headline = str(finding.metadata.get("title") or finding.platform)
        return ("news_or_regulatory", "medium", f"New {finding.entity_type} hit: {headline[:90]}")

    title = str(finding.metadata.get("title") or finding.metadata.get("handle") or finding.platform)
    return ("social_or_web", "info", f"New {finding.platform} finding: {title[:90]}")


def diff_reports(previous_fingerprints: set[str], current_report: ScanReport) -> list[MonitorAlert]:
    """Return MonitorAlert entries for new positive findings absent from previous snapshot."""
    alerts: list[MonitorAlert] = []
    for f in current_report.findings:
        if f.exists is not True:
            continue
        fp = _finding_fingerprint(f)
        if fp in previous_fingerprints:
            continue
        cat, sev, title = _classify_alert(f)
        alerts.append(
            MonitorAlert(
                category=cat,  # type: ignore[arg-type]
                severity=sev,  # type: ignore[arg-type]
                platform=f.platform,
                title=title,
                url=f.url,
                evidence=f"Detected by {f.source_tool} (confidence {f.confidence:.2f}, signals={f.signals})",
            )
        )
    return alerts


class MonitorStore:
    """File-backed store for monitor configs and JSONL alert history."""

    def __init__(self, settings: SIIGSettings | None = None) -> None:
        self.settings = settings or get_settings()

    def load_all(self) -> list[MonitorConfig]:
        path = self.settings.monitors_file_path
        if not path.is_file():
            return []
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            return []
        if not isinstance(raw, list):
            return []
        return [MonitorConfig.model_validate(item) for item in raw]

    def save_all(self, monitors: list[MonitorConfig]) -> None:
        path = self.settings.monitors_file_path
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = [m.model_dump(mode="json") for m in monitors]
        path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    def add(self, config: MonitorConfig) -> MonitorConfig:
        monitors = self.load_all()
        monitors.append(config)
        self.save_all(monitors)
        return config

    def get(self, monitor_id: str) -> MonitorConfig | None:
        return next((m for m in self.load_all() if m.monitor_id == monitor_id), None)

    def remove(self, monitor_id: str) -> bool:
        monitors = self.load_all()
        kept = [m for m in monitors if m.monitor_id != monitor_id]
        if len(kept) == len(monitors):
            return False
        self.save_all(kept)
        return True

    def _history_path(self, monitor_id: str) -> Path:
        return self.settings.monitor_history_dir / f"{monitor_id}.jsonl"

    def load_latest_snapshot(self, monitor_id: str) -> dict[str, Any] | None:
        hist = self._history_path(monitor_id)
        if not hist.is_file():
            return None
        lines = [ln for ln in hist.read_text(encoding="utf-8").splitlines() if ln.strip()]
        if not lines:
            return None
        try:
            return json.loads(lines[-1])
        except ValueError:
            return None

    def append_snapshot(self, monitor_id: str, result: MonitorRunResult, report: ScanReport) -> None:
        hist = self._history_path(monitor_id)
        hist.parent.mkdir(parents=True, exist_ok=True)
        fingerprints = sorted(
            {_finding_fingerprint(f) for f in report.findings if f.exists is True}
        )
        entry = {
            "checked_at": result.checked_at.isoformat(),
            "scan_id": result.scan_id,
            "is_baseline": result.is_baseline,
            "fingerprints": fingerprints,
            "alerts": [a.model_dump(mode="json") for a in result.alerts],
        }
        with hist.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(entry, ensure_ascii=False) + "\n")

    def is_due(self, monitor: MonitorConfig, now: datetime | None = None) -> bool:
        if not monitor.enabled:
            return False
        if monitor.last_run_at is None:
            return True
        ref_now = now or utc_now()
        last = monitor.last_run_at
        if last.tzinfo is None:
            last = last.replace(tzinfo=timezone.utc)
        return (ref_now - last) >= timedelta(hours=monitor.interval_hours)


async def _post_webhook(url: str, result: MonitorRunResult) -> None:
    try:
        async with httpx.AsyncClient(verify=True, timeout=6.0) as client:
            await client.post(url, json=result.model_dump(mode="json"))
    except httpx.RequestError:
        pass


async def run_monitor_check(
    monitor_id: str,
    *,
    settings: SIIGSettings | None = None,
    offline: bool = False,
    adapters: list[Any] | None = None,
) -> MonitorRunResult:
    """Execute one scheduled re-scan for `monitor_id`, diff against baseline, and persist alerts."""
    cfg = settings or get_settings()
    store = MonitorStore(cfg)
    monitor = store.get(monitor_id)
    if monitor is None:
        raise KeyError(f"Monitor {monitor_id!r} not found.")

    target = await async_build_target_input(
        phone=monitor.phone,
        email=monitor.email,
        domain=monitor.domain,
        company_name=monitor.company_name,
        cin=monitor.cin,
        gstin=monitor.gstin,
        manual_usernames=monitor.usernames,
        default_region=monitor.region,
        check_mx=not offline,
        dns_timeout=cfg.dns_timeout,
    )
    report = await run_scan(
        target,
        settings=cfg,
        adapters=adapters,
        offline=offline,
        mode="monitor",
        output_dir=cfg.reports_dir,
        export_json=True,
        export_html=True,
        write_audit=True,
    )

    prev = store.load_latest_snapshot(monitor_id)
    is_baseline = prev is None
    prev_fps = set(prev.get("fingerprints") or []) if prev else set()
    alerts = [] if is_baseline else diff_reports(prev_fps, report)

    result = MonitorRunResult(
        monitor_id=monitor.monitor_id,
        monitor_name=monitor.name,
        scan_id=report.scan_id,
        previous_scan_id=prev.get("scan_id") if prev else None,
        is_baseline=is_baseline,
        alerts=alerts,
    )
    store.append_snapshot(monitor_id, result, report)

    # Update monitor metadata
    all_monitors = store.load_all()
    for idx, m in enumerate(all_monitors):
        if m.monitor_id == monitor_id:
            all_monitors[idx] = m.model_copy(
                update={
                    "last_run_at": result.checked_at,
                    "last_scan_id": report.scan_id,
                    "last_alert_count": len(alerts),
                }
            )
            break
    store.save_all(all_monitors)

    if alerts and cfg.alert_webhook_url:
        await _post_webhook(cfg.alert_webhook_url, result)

    return result


def create_monitor_config(
    *,
    name: str,
    phone: str | None = None,
    email: str | None = None,
    domain: str | None = None,
    company_name: str | None = None,
    cin: str | None = None,
    gstin: str | None = None,
    usernames: list[str] | None = None,
    region: str = "IN",
    interval_hours: int = 24,
) -> MonitorConfig:
    """Validate and construct a new MonitorConfig."""
    if not any((phone, email, domain, company_name, cin, gstin)):
        raise ValueError("Monitor requires at least one target field.")
    return MonitorConfig(
        monitor_id=str(uuid.uuid4())[:8],
        name=name.strip() or "Unnamed Monitor",
        phone=phone,
        email=email,
        domain=domain,
        company_name=company_name,
        cin=cin,
        gstin=gstin,
        usernames=list(usernames or []),
        region=(region or "IN").strip().upper(),
        interval_hours=interval_hours,
    )
