"""Tests for SIIG orchestrator: concurrency, failure isolation, dedup, correlation, and audit."""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path

import httpx

from siig.adapters.base import BaseAdapter
from siig.config import SIIGSettings
from siig.normalizer import build_target_input
from siig.orchestrator import correlate_findings, deduplicate_findings, run_scan
from siig.reporter import compute_findings_sha256
from siig.schemas import AdapterResult, Finding, TargetInput


class _StaticAdapter(BaseAdapter):
    def __init__(self, name: str, findings: list[Finding], *, delay: float = 0.0, boom: bool = False):
        self.name = name
        self.description = f"test adapter {name}"
        self.supported_entities = ("email", "username")
        self._findings = findings
        self._delay = delay
        self._boom = boom

    def is_applicable(self, target: TargetInput) -> bool:
        return True

    async def collect(self, target: TargetInput, *, client: httpx.AsyncClient | None = None, timeout: float | None = None) -> AdapterResult:
        started = time.monotonic()
        if self._delay:
            await asyncio.sleep(self._delay)
        if self._boom:
            raise RuntimeError("boom!")
        return self.build_result(self._findings, started_monotonic=started)


def test_deduplicate_prefers_positive_non_error_and_merges_metadata() -> None:
    err_f = Finding(
        entity_type="username",
        source_tool="username_pivot",
        platform="GitHub",
        exists=None,
        url="https://github.com/alice/",
        metadata={"handle": "alice"},
        confidence=0.0,
        error="timeout",
    )
    ok_f = Finding(
        entity_type="username",
        source_tool="username_pivot",
        platform="github",
        exists=True,
        url="https://github.com/alice",
        metadata={"public_repos": 7},
        confidence=0.72,
    )
    deduped = deduplicate_findings([err_f, ok_f])
    assert len(deduped) == 1
    assert deduped[0].exists is True
    assert deduped[0].error is None
    assert deduped[0].metadata == {"public_repos": 7, "handle": "alice"}


def test_correlate_cross_tool_and_profile_hints() -> None:
    target = build_target_input(phone="9820012345", email="alice@example.com", check_mx=False)
    findings = [
        Finding(
            entity_type="email",
            source_tool="email_profiles",
            platform="Gravatar",
            exists=True,
            url="https://gravatar.com/alice",
            confidence=0.95,
            metadata={"preferred_username": "alice"},
        ),
        Finding(
            entity_type="username",
            source_tool="username_pivot",
            platform="Gravatar",
            exists=True,
            url="https://gravatar.com/alice",
            confidence=0.72,
            metadata={"handle": "alice"},
        ),
    ]
    links = correlate_findings(target, findings)
    relations = {lnk.relation for lnk in links}
    assert "derived_handle" in relations
    assert "shared_profile_hint" in relations
    assert "cross_tool_match" in relations
    assert "shared_target_scan" in relations


async def test_orchestrator_isolates_timeout_and_crash_and_logs_hashed_audit(tmp_path: Path) -> None:
    settings = SIIGSettings(logs_dir=tmp_path / "logs", reports_dir=tmp_path / "reports")
    target = build_target_input(phone="9820012345", email="alice@example.com", check_mx=False)

    adapters: list[BaseAdapter] = [
        _StaticAdapter(
            "fast_ok",
            [
                Finding(
                    entity_type="email",
                    source_tool="fast_ok",
                    platform="Gravatar",
                    exists=True,
                    url="https://gravatar.com/alice",
                    confidence=0.9,
                )
            ],
        ),
        _StaticAdapter("crashing", [], boom=True),
        _StaticAdapter("slow_timeout", [], delay=1.5),
    ]

    progress_events: list[tuple[str, str]] = []
    report = await run_scan(
        target,
        settings=settings,
        adapters=adapters,
        adapter_timeout=0.15,
        mode="test",
        output_dir=settings.reports_dir,
        export_json=True,
        export_html=True,
        write_audit=True,
        progress_callback=lambda st: progress_events.append((st.name, st.status)),
    )

    by_name = {s.name: s for s in report.tool_statuses}
    assert by_name["fast_ok"].status == "completed"
    assert by_name["crashing"].status == "error"
    assert by_name["slow_timeout"].status == "timed_out"
    assert report.summary.positive_findings == 1
    assert report.raw_findings_sha256 == compute_findings_sha256(report.findings)
    assert (settings.reports_dir / f"{report.scan_id}.json").is_file()
    assert (settings.reports_dir / f"{report.scan_id}.html").is_file()
    assert any(name == "fast_ok" and status == "completed" for name, status in progress_events)

    # Audit log must exist and contain NO raw phone/email PII.
    audit_lines = settings.audit_log_path.read_text(encoding="utf-8").strip().splitlines()
    assert len(audit_lines) == 1
    entry = json.loads(audit_lines[0])
    assert entry["scan_id"] == report.scan_id
    assert entry["input_hash"] == report.input_hash
    assert set(entry["tools_executed"]) == {"fast_ok", "crashing", "slow_timeout"}
    assert "9820012345" not in audit_lines[0]
    assert "alice@example.com" not in audit_lines[0]

    # Coverage matrix discloses login-walled Meta/social platforms explicitly.
    cov_platforms = {c.platform: c.coverage_status for c in report.coverage_matrix}
    assert cov_platforms["Facebook"] == "login_walled_manual"
    assert cov_platforms["Instagram"] == "login_walled_manual"
    assert cov_platforms["Threads"] == "login_walled_manual"
    assert cov_platforms["LinkedIn"] == "login_walled_manual"
    assert cov_platforms["X / Twitter"] == "login_walled_manual"

    # Redacted demo report masks raw PII while preserving original SHA-256 digest.
    redacted_report = await run_scan(
        target,
        settings=settings,
        adapters=adapters[:1],
        redact=True,
        write_audit=False,
    )
    assert redacted_report.redacted is True
    assert "9820012345" not in redacted_report.model_dump_json()
    assert "alice@example.com" not in redacted_report.model_dump_json()
