"""End-to-end tests covering FireMon-parity enterprise modules M36 through M45."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from tirfirewall.cli.main import app as cli_app
from tirfirewall.core.config import AppConfig
from tirfirewall.core.constants import MODULE_REGISTRY
from tirfirewall.core.exceptions import ScopeViolationError
from tirfirewall.core.orchestrator import AssessmentOrchestrator
from tirfirewall.database.connection import connect_db
from tirfirewall.database.repository import TIRRepository
from tirfirewall.engines.collection.manager import CollectionJob, plan_or_execute_collection
from tirfirewall.engines.optimization.workbench import build_optimization_workbench
from tirfirewall.engines.ownership.engine import RuleOwnershipManager
from tirfirewall.engines.policy_intel.engine import evaluate_normalization_intelligence
from tirfirewall.engines.policy_repo.engine import UnifiedPolicyRepository
from tirfirewall.engines.policy_search.engine import search_policies
from tirfirewall.engines.prechange.workflow import PreChangeWorkflow
from tirfirewall.engines.recertification.engine import RecertificationManager
from tirfirewall.evidence.manager import EvidenceManager
from tirfirewall.integrations.itsm import export_itsm_tickets, send_itsm_ticket_live
from tirfirewall.intelligence.store import IntelligenceStore
from tirfirewall.security.audit import AuditLogger
from tirfirewall.security.vault import ConfigVault

EXAMPLES = Path(__file__).resolve().parents[2] / "examples"


def test_module_registry_contains_m36_to_m45() -> None:
    for i in range(1, 46):
        assert f"M{i:02d}" in MODULE_REGISTRY


def test_m36_to_m45_full_enterprise_workflow(tmp_path: Path) -> None:
    cfg = AppConfig(workspace_dir=tmp_path / "ws")
    cfg.ensure_dirs()
    conn = connect_db(cfg.db_path)
    repo = TIRRepository(conn)
    audit = AuditLogger(conn, signing_key_path=cfg.workspace_dir / "audit.pem")
    intel = IntelligenceStore(cfg.intel_db_path)
    vault = ConfigVault(cfg.vault_dir)
    ev = EvidenceManager(cfg.evidence_dir, repo, audit)
    orch = AssessmentOrchestrator(cfg, repo, audit, intel, vault, ev)

    try:
        # M36: Assess FortiGate v1 + Palo Alto -> auto-commits revisions & rule index
        fg1, _ = orch.assess_file(EXAMPLES / "fortigate_enterprise.conf", engagement_id="ENG-FM", asset_id="fw-hq-01")
        orch.assess_file(EXAMPLES / "paloalto_edge.xml", engagement_id="ENG-FM", asset_id="pa-edge-01")

        # M38: Upload remediated FortiGate v2 for SAME asset_id -> auto-generates change event!
        orch.assess_file(EXAMPLES / "fortigate_remediated.conf", engagement_id="ENG-FM", asset_id="fw-hq-01")
        pol_repo = UnifiedPolicyRepository(conn, audit)
        revs = pol_repo.list_revisions(asset_id="fw-hq-01")
        assert len(revs) == 2
        events = pol_repo.list_change_events(asset_id="fw-hq-01")
        assert len(events) == 1 and events[0]["total_changes"] > 0

        # M37: Secure device collection enforces scope/auth and defaults to dry-run
        with pytest.raises(ScopeViolationError):
            plan_or_execute_collection(CollectionJob(vendor="fortinet", host="10.0.0.1"), audit)
        plan = plan_or_execute_collection(
            CollectionJob(
                vendor="fortinet", host="10.0.0.1", dry_run=True,
                authorized=True, authorization_ref="SOW-FM", allowed_scope=["10.0.0.0/24"],
            ),
            audit,
        )
        assert plan["status"] == "DRY_RUN_READY" and plan["readonly_target"] == "show full-configuration"

        # M39: Normalized Policy Intelligence detects mixed pre-NAT vs post-NAT semantics!
        norms = pol_repo.list_latest_normalized_for_engagement("ENG-FM")
        p_intel = evaluate_normalization_intelligence(norms)
        assert p_intel["strict_cross_vendor_equivalence"] is False
        assert p_intel["warnings"]

        # M41: Rule Ownership persists independently of config uploads!
        own = RuleOwnershipManager(conn, audit)
        own.set_owner("fw-hq-01", "2", owner="WebTeam", business_app="CustomerPortal", department="Digital", ticket_ref="CHG-2027-10")
        assert len(own.list_owners("fw-hq-01")) == 1

        # M40: Advanced CIDR-aware PQL search
        hits_owned = search_policies(conn, "vendor:fortinet owner:WebTeam action:allow", engagement_id="ENG-FM")
        assert len(hits_owned) == 1 and hits_owned[0]["business_app"] == "CustomerPortal"
        hits_unowned = search_policies(conn, "vendor:fortinet unowned", engagement_id="ENG-FM")
        assert len(hits_unowned) >= 1
        hits_cidr = search_policies(conn, "vendor:fortinet dst:10.20.0.10", engagement_id="ENG-FM")
        assert len(hits_cidr) >= 1

        # M42: Rule Recertification campaign & decide
        recert = RecertificationManager(conn, audit)
        camp = recert.start_campaign("ENG-FM", due_days=14)
        assert camp["rules_queued"] >= 2
        st0 = recert.status(campaign_id=camp["campaign_id"])
        rec_item = next(r for r in st0["records"] if r["asset_id"] == "fw-hq-01" and r["rule_id"] == "2")
        dec = recert.decide(rec_item["recert_id"], "DECERTIFIED", reviewer="CISO", justification="Migrated to new WAF")
        assert dec["status"] == "DECERTIFIED"
        st1 = recert.status(campaign_id=camp["campaign_id"])
        assert st1["decertified"] == 1

        # M43: Optimization Workbench elevates decertified active rule to priority 95!
        wb = build_optimization_workbench(conn, pol_repo, "ENG-FM")
        assert wb["items"][0]["action_category"] == "SAFE_DECOMMISSION_CANDIDATE"
        assert wb["items"][0]["owner"] == "WebTeam"

        # M44: Pre-change workflow wraps what-if and records reviewer sign-off
        pc = PreChangeWorkflow(conn, audit)
        fg_latest = pol_repo.get_latest_normalized("fw-hq-01")
        assert fg_latest is not None
        chg_spec = json.loads((EXAMPLES / "whatif_proposed_rule.json").read_text(encoding="utf-8"))
        chg = pc.submit("ENG-FM", fg_latest, chg_spec, requester="netops-alice")
        assert chg["verdict"] == "REJECT_OR_TIGHTEN" and chg["approval_status"] == "PENDING"
        dec_chg = pc.decide(chg["change_id"], "REJECTED", approver="sec-bob", comment="Opens DB to WAN")
        assert dec_chg["approval_status"] == "REJECTED"

        # M45: ITSM exporters (ServiceNow, Jira, BMC) + live opt-in guard
        findings = repo.list_findings(assessment_id=fg1.assessment_id)
        for prov in ("servicenow", "jira", "bmc"):
            p_out = export_itsm_tickets(findings, prov, tmp_path / f"{prov}.json", min_severity="High")
            doc = json.loads(p_out.read_text(encoding="utf-8"))
            assert doc["provider"] == prov and doc["ticket_count"] >= 1
        with pytest.raises(ScopeViolationError):
            send_itsm_ticket_live("https://itsm.example/api", {"a": 1}, opt_in_send=False)
        with pytest.raises(ScopeViolationError, match="HTTPS"):
            send_itsm_ticket_live("http://itsm.example/api", {"a": 1}, opt_in_send=True)

        # CLI smoke check for new subcommands
        runner = CliRunner()
        ws = str(cfg.workspace_dir)
        assert runner.invoke(cli_app, ["repo", "revisions", "-e", "ENG-FM", "--workspace", ws]).exit_code == 0
        assert runner.invoke(cli_app, ["changes", "list", "-e", "ENG-FM", "--workspace", ws]).exit_code == 0
        assert runner.invoke(cli_app, ["policy-intel", "ENG-FM", "--workspace", ws]).exit_code == 0
        assert runner.invoke(cli_app, ["query", "vendor:fortinet action:allow", "-e", "ENG-FM", "--workspace", ws]).exit_code == 0
        assert runner.invoke(cli_app, ["optimize", "ENG-FM", "--workspace", ws]).exit_code == 0
        assert runner.invoke(cli_app, ["recertify", "status", "-e", "ENG-FM", "--workspace", ws]).exit_code == 0
        assert runner.invoke(cli_app, ["prechange", "list", "-e", "ENG-FM", "--workspace", ws]).exit_code == 0
        assert runner.invoke(cli_app, ["itsm", "export", "ENG-FM", "--provider", "jira", "-o", str(tmp_path / "cli_jira.json"), "--workspace", ws]).exit_code == 0
        assert runner.invoke(cli_app, ["collect", "-v", "fortinet", "--host", "10.0.0.1", "--authorized", "--auth-ref", "SOW-1", "--scope", "10.0.0.0/24", "--workspace", ws]).exit_code == 0

        # Audit chain still 100% valid across all M36-M45 operations!
        ok, cnt, err = audit.verify_chain()
        assert ok is True and cnt >= 8 and err is None
    finally:
        intel.close()
        conn.close()
