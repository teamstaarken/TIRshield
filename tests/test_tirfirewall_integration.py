"""Integration tests for TIRfirewall (Engine #15): catalog, router, adapter CLI modes, normalizer, and reports."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from unittest.mock import patch

from tirshield.adapters.registry import create_default_registry
from tirshield.catalog import TOOL_BY_ID, build_synchronized_workflow_plan
from tirshield.config import DEFAULT_ENGINE_FOLDERS, Settings
from tirshield.models import EngagementRecord, JobExecutionSpec
from tirshield.normalizer import normalize_payload
from tirshield.reporting import build_report_bundle, render_html_report, write_pdf_report
from tirshield.router import build_routing_plan, detect_artifact_kind


def test_catalog_workflow_and_router_include_tirfirewall(tmp_path: Path) -> None:
    assert "tirfirewall" in TOOL_BY_ID and TOOL_BY_ID["tirfirewall"]["phase"] == 2
    plan = build_synchronized_workflow_plan(["tirfirewall", "tirweb"], include_llm_synthesis=True)
    assert plan["ordered_engines"] == ["tirfirewall", "tirweb", "staarken_ai"]
    handoffs = {(h["from"], h["to"]) for h in plan["handoffs"]}
    assert ("tirfirewall", "staarken_ai") in handoffs

    # Keyword routing
    route = build_routing_plan("Audit FortiGate firewall rulebase and generate stig-ckl report")
    assert any(d.engine_id == "tirfirewall" for d in route.decisions)

    # Artifact classification
    fg = tmp_path / "edge.conf"
    fg.write_text("config firewall policy\nend\n", encoding="utf-8")
    assert detect_artifact_kind(fg) == "firewall_config"

    pf = tmp_path / "fw.xml"
    pf.write_text("<pfsense><filter></filter></pfsense>", encoding="utf-8")
    assert detect_artifact_kind(pf) == "firewall_config"

    mt = tmp_path / "router.rsc"
    mt.write_text("/ip firewall filter add action=accept\n", encoding="utf-8")
    assert detect_artifact_kind(mt) == "firewall_config"

    aws_fw = tmp_path / "netfw.json"
    aws_fw.write_text('{"aws_netfw": true, "FirewallName": "edge"}', encoding="utf-8")
    assert detect_artifact_kind(aws_fw) == "firewall_config"

    # Existing DB detection must remain intact
    sq = tmp_path / "sample.sqlite"
    sq.write_bytes(b"SQLite format 3\x00")
    assert detect_artifact_kind(sq) == "database_file"


def test_tirfirewall_adapter_command_modes(tmp_path: Path) -> None:
    cfg = Settings(workspace_root=tmp_path / "ws", data_dir=tmp_path / "data")
    for _, (folder, _) in DEFAULT_ENGINE_FOLDERS.items():
        (cfg.workspace_root / folder).mkdir(parents=True, exist_ok=True)
    fw_cfg = tmp_path / "fortigate.conf"
    fw_cfg.write_text("config system global\nend\n", encoding="utf-8")
    fw_cmp = tmp_path / "fortigate_v2.conf"
    fw_cmp.write_text("config system global\nend\n", encoding="utf-8")

    with patch.dict(os.environ, {"TIRSHIELD_TIRFIREWALL_PYTHON": sys.executable}):
        reg = create_default_registry(cfg)
        adapter = reg.get("tirfirewall")
        assert str(cfg.workspace_root / "TIRfirewall") in adapter.extra_env()["PYTHONPATH"]
        out = tmp_path / "fw_out"

        # assess (default)
        argv_assess, _, _, _ = adapter.build_command(
            JobExecutionSpec(
                job_id="J1", run_id="R1", engagement_id="ENG-FW", client="Acme",
                prompt="fw", parameters={"action": "assess", "config_path": str(fw_cfg), "baseline": "enterprise_perimeter", "vendor": "fortigate"},
            ),
            out,
        )
        assert "tirfirewall.cli.main" in argv_assess and "assess" in argv_assess
        assert "--baseline" in argv_assess and "enterprise_perimeter" in argv_assess
        assert "--vendor" in argv_assess and "fortigate" in argv_assess
        assert "json,html,pdf,csv,excel" in argv_assess

        # readiness / hygiene / diff / simulate / vendors
        argv_r, _, _, _ = adapter.build_command(
            JobExecutionSpec(job_id="J2", run_id="R1", engagement_id="E", client="C", prompt="p", parameters={"action": "readiness", "config_path": str(fw_cfg)}),
            out,
        )
        assert "readiness" in argv_r

        argv_h, _, _, _ = adapter.build_command(
            JobExecutionSpec(job_id="J3", run_id="R1", engagement_id="E", client="C", prompt="p", parameters={"action": "hygiene", "config_path": str(fw_cfg)}),
            out,
        )
        assert "hygiene" in argv_h

        argv_d, _, _, _ = adapter.build_command(
            JobExecutionSpec(job_id="J4", run_id="R1", engagement_id="E", client="C", prompt="p", parameters={"action": "diff", "config_path": str(fw_cfg), "compare_config_path": str(fw_cmp)}),
            out,
        )
        assert "diff" in argv_d and str(fw_cmp) in argv_d

        argv_s, _, _, _ = adapter.build_command(
            JobExecutionSpec(
                job_id="J5", run_id="R1", engagement_id="E", client="C", prompt="p",
                parameters={"action": "simulate", "config_path": str(fw_cfg), "src_ip": "1.2.3.4", "dst_ip": "10.0.0.5", "port": "443", "proto": "tcp", "in_zone": "WAN", "out_zone": "DMZ"},
            ),
            out,
        )
        assert "simulate" in argv_s and "--in-zone" in argv_s and "DMZ" in argv_s

        argv_v, _, _, _ = adapter.build_command(
            JobExecutionSpec(job_id="J6", run_id="R1", engagement_id="E", client="C", prompt="p", parameters={"action": "vendors"}),
            out,
        )
        assert "vendors" in argv_v and "--json" in argv_v


def test_tirfirewall_normalizer_and_html_pdf_report(tmp_path: Path) -> None:
    payload = {
        "tirsuite_schema": "tirfirewall.export.v1",
        "hostname": "EDGE-FW-01",
        "vendor": "Fortinet",
        "platform": "FortiGate",
        "findings": [
            {
                "finding_id": "FW-001",
                "fingerprint": "abc123def456",
                "check_id": "RB-001",
                "module_id": "M04",
                "title": "Overly Permissive Any-Any Allow Rule",
                "asset_hostname": "EDGE-FW-01",
                "target": "policy-id-12",
                "rule_id": "12",
                "severity": "High",
                "cvss_score": None,
                "cvss_reason_na": "Configuration finding; internal risk score used instead of CVSS",
                "internal_risk": {"score": 82.5, "methodology": "TIRfirewall Internal Config Risk v1.0"},
                "cwe": "CWE-284",
                "cis_references": ["CIS FortiGate 2.1.1"],
                "cert_in_references": ["CERT-In Directions 2022"],
                "pci_dss_references": ["PCI DSS 1.2.1"],
                "observation": "Rule 12 permits src=all dst=all service=ALL.",
                "technical_evidence": "set srcaddr all\nset dstaddr all\nset service ALL",
                "security_impact": "Expands lateral movement and internet exposure.",
                "business_impact": "High breach likelihood.",
                "recommendation": "Restrict source, destination, and service to explicit least-privilege objects.",
                "status": "Open",
                "validation_status": "verified",
                "evidence_refs": [{"evidence_id": "EV-1", "excerpt": "edit 12 -> action accept", "line_ref": "142"}],
            },
            {
                "finding_id": "FW-002",
                "fingerprint": "cve999888777",
                "check_id": "CVE-2024-21762",
                "module_id": "M11",
                "title": "FortiOS SSL-VPN Vulnerability",
                "asset_hostname": "EDGE-FW-01",
                "target": "sslvpn-portal",
                "severity": "Critical",
                "cvss_score": 9.8,
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "cve": "CVE-2024-21762",
                "cwe": "CWE-787",
                "observation": "Firmware branch matches affected advisory.",
                "recommendation": "Upgrade FortiOS to patched release.",
                "status": "Open",
                "validation_status": "unverified",
            },
        ],
    }
    findings = normalize_payload("tirfirewall", payload, engagement_id="ENG-FW", run_id="RUN-1", job_id="JOB-1")
    assert len(findings) == 2
    rb = next(f for f in findings if f.engine_finding_id == "RB-001")
    assert rb.cvss_score is None  # Never fabricated for config finding!
    assert "82.5/100" in rb.severity_rationale
    assert "CIS: CIS FortiGate 2.1.1" in rb.compliance_refs
    assert "EV-1" in rb.evidence
    assert rb.confidence == "High"

    cve = next(f for f in findings if f.engine_finding_id == "CVE-2024-21762")
    assert cve.cvss_score == 9.8
    assert "CVE-2024-21762" in cve.compliance_refs

    eng = EngagementRecord(id="ENG-FW", name="Firewall Audit", client="Acme")
    bundle = build_report_bundle(eng, [], [], findings)
    html_doc = render_html_report(bundle)
    assert "Overly Permissive Any-Any Allow Rule" in html_doc
    assert "FortiOS SSL-VPN Vulnerability" in html_doc
    pdf_out = tmp_path / "fw_report.pdf"
    write_pdf_report(html_doc, pdf_out)
    assert pdf_out.exists() and pdf_out.read_bytes().startswith(b"%PDF-")
