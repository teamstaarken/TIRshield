"""Tests for two-signal entity matching, relationship graph, and scheduled monitoring."""

from __future__ import annotations

import json
import time
from pathlib import Path

import httpx

from siig.adapters.base import BaseAdapter
from siig.cli import main as cli_main
from siig.config import SIIGSettings
from siig.graph import apply_two_signal_matching, build_relationship_graph, render_graph_svg
from siig.monitor import MonitorStore, create_monitor_config, diff_reports, run_monitor_check
from siig.normalizer import build_target_input
from siig.orchestrator import run_scan
from siig.schemas import AdapterResult, Finding, TargetInput


def test_two_signal_matching_separates_single_signal_from_corroborated() -> None:
    target = build_target_input(
        domain="staarken.example",
        email="alice@staarken.example",
        company_name="Staarken Infosec",
        check_mx=False,
    )
    single_handle_hit = Finding(
        entity_type="username",
        source_tool="username_pivot",
        platform="GitLab",
        exists=True,
        url="https://gitlab.com/alice",
        confidence=0.72,
        signals=["username:alice"],
        metadata={"handle": "alice"},
    )
    corroborated_handle_hit = Finding(
        entity_type="username",
        source_tool="username_pivot",
        platform="GitHub",
        exists=True,
        url="https://github.com/alice",
        confidence=0.72,
        signals=["username:alice"],
        metadata={"handle": "alice", "blog": "https://staarken.example"},
    )
    lookalike_hit = Finding(
        entity_type="domain",
        source_tool="attack_surface",
        platform="Lookalike Domain (Active DNS)",
        exists=True,
        url="https://staarken-login.example",
        confidence=0.86,
        signals=["domain:staarken.example"],
        metadata={"target_domain": "staarken.example", "lookalike_domain": "staarken-login.example", "phishing_risk": "high"},
    )

    matched = apply_two_signal_matching(target, [single_handle_hit, corroborated_handle_hit, lookalike_hit])
    by_plat = {f.platform: f for f in matched}
    assert by_plat["GitLab"].corroborated is False
    assert by_plat["GitLab"].confidence <= 0.55
    assert by_plat["GitLab"].metadata["matching_rule"] == "single_signal_unverified"

    assert by_plat["GitHub"].corroborated is True
    assert "domain:staarken.example" in by_plat["GitHub"].signals
    assert by_plat["GitHub"].metadata["matching_rule"] == "two_signal_corroborated"

    assert by_plat["Lookalike Domain (Active DNS)"].corroborated is True

    graph = build_relationship_graph(target, matched, [])
    node_ids = {n.id for n in graph.nodes}
    assert "company:staarken infosec" in node_ids
    assert "domain:staarken.example" in node_ids
    assert "domain:staarken-login.example" in node_ids
    svg = render_graph_svg(graph)
    assert svg.startswith("<svg")
    assert "staarken-login.example" in svg


class _ScriptedMonitorAdapter(BaseAdapter):
    name = "scripted_monitor"
    description = "test monitor emitter"
    supported_entities = ("domain",)

    def __init__(self, phase_findings: list[Finding]) -> None:
        self._findings = phase_findings

    def is_applicable(self, target: TargetInput) -> bool:
        return True

    async def collect(self, target: TargetInput, *, client: httpx.AsyncClient | None = None, timeout: float | None = None) -> AdapterResult:
        return self.build_result(self._findings, started_monotonic=time.monotonic())


async def test_monitor_baseline_and_diff_alerts(tmp_path: Path) -> None:
    settings = SIIGSettings(
        logs_dir=tmp_path / "logs",
        reports_dir=tmp_path / "reports",
        monitors_dir=tmp_path / "monitors",
    )
    store = MonitorStore(settings)
    mon = create_monitor_config(
        name="Staarken Watch",
        domain="staarken.example",
        company_name="Staarken Infosec",
    )
    store.add(mon)

    # First run -> baseline (0 alerts)
    base_finding = Finding(
        entity_type="domain",
        source_tool="attack_surface",
        platform="Lookalike Domain (Active DNS)",
        exists=True,
        url="https://staarken.in",
        confidence=0.86,
        metadata={"kind": "lookalike_domain", "lookalike_domain": "staarken.in", "phishing_risk": "medium"},
    )
    res1 = await run_monitor_check(
        mon.monitor_id,
        settings=settings,
        offline=True,
        adapters=[_ScriptedMonitorAdapter([base_finding])],
    )
    assert res1.is_baseline is True
    assert res1.alerts == []

    # Second run -> new lookalike + new GitHub commit leak + new GDELT news -> 3 alerts
    new_findings = [
        base_finding,
        Finding(
            entity_type="domain",
            source_tool="attack_surface",
            platform="Lookalike Domain (Active DNS)",
            exists=True,
            url="https://staarken-login.example",
            confidence=0.86,
            metadata={"kind": "lookalike_domain", "lookalike_domain": "staarken-login.example", "phishing_risk": "high"},
        ),
        Finding(
            entity_type="record",
            source_tool="dev_forums",
            platform="GitHub Commits",
            exists=True,
            url="https://github.com/acme/repo/commit/123",
            confidence=0.88,
            metadata={"kind": "commit_leak_clue", "repository": "acme/repo"},
        ),
        Finding(
            entity_type="news",
            source_tool="news_intel",
            platform="GDELT (news.example)",
            exists=True,
            url="https://news.example/breach",
            confidence=0.65,
            metadata={"title": "Staarken breach report"},
        ),
    ]
    res2 = await run_monitor_check(
        mon.monitor_id,
        settings=settings,
        offline=True,
        adapters=[_ScriptedMonitorAdapter(new_findings)],
    )
    assert res2.is_baseline is False
    assert len(res2.alerts) == 3
    categories = {a.category for a in res2.alerts}
    assert categories == {"lookalike_domain", "leak_or_code", "news_or_regulatory"}


def test_cli_monitor_lifecycle(tmp_path: Path, monkeypatch, capsys) -> None:
    monkeypatch.setenv("SIIG_MONITOR_DIR", str(tmp_path / "monitors"))
    monkeypatch.setenv("SIIG_REPORT_DIR", str(tmp_path / "reports"))
    monkeypatch.setenv("SIIG_LOG_DIR", str(tmp_path / "logs"))

    assert cli_main(["monitor", "add", "--name", "Acme", "--domain", "example.com"]) == 0
    out = capsys.readouterr().out
    assert "Added monitor" in out

    assert cli_main(["monitor", "list"]) == 0
    list_out = capsys.readouterr().out
    assert "Acme" in list_out

    assert cli_main(["monitor", "run", "--due", "--offline"]) == 0
    run_out = capsys.readouterr().out
    assert "baseline snapshot saved" in run_out
