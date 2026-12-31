from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import time
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from tirad import __version__
from tirad.core.baseline import compare_assessments
from tirad.core.benchmarks import evaluate_benchmarks
from tirad.core.catalog import enrich_findings, validate_finding_dod
from tirad.core.compliance import enrich_findings_with_compliance
from tirad.core.coverage import compute_detection_coverage
from tirad.core.database import db_stats, init_db, record_audit_event, record_run
from tirad.core.doctor import run_doctor
from tirad.core.evidence import EvidenceIntegrityError, EvidenceRepository
from tirad.core.freshness import apply_evidence_freshness_policies
from tirad.core.guardrails import (
    GuardrailViolationError,
    assert_capability_allowed,
    scan_module_sources_for_violations,
    verify_guardrails,
)
from tirad.core.plugins import PluginManifest, PluginRegistry, build_default_plugin_registry
from tirad.core.risk import MAX_COMPENSATING_REDUCTION, score_findings_business_risk
from tirad.core.schema import (
    Confidence,
    EvidenceState,
    Finding,
    FindingStatus,
    REQUIRED_FINDING_FIELDS,
    ScanReport,
    Severity,
)
from tirad.core.scope import ScopeEngine, ScopeViolationError, guard_network_target
from tirad.core.telemetry import CancellationToken, IncrementalGraphBuilder, JobCheckpoint, PerfTelemetry
from tirad.core.validation import validate_findings
from tirad.core.vault import CredentialVault, verify_no_unredacted_secrets

ROOT = Path(__file__).resolve().parent.parent


def test_scope_engine_deny_precedence_ipv6_mapped_and_dns_revalidation(tmp_path: Path) -> None:
    scope_file = tmp_path / "scope.txt"
    scope_file.write_text(
        "\n".join([
            "# Lab scope",
            "10.10.0.0/16",
            "10.20.0.10-10.20.0.20",
            "*.lab.local",
            "!10.10.99.0/24",
            "exclude: 10.10.1.5",
            "deny: dc-prod.lab.local",
        ]),
        encoding="utf-8",
    )
    engine = ScopeEngine(scope_file)
    assert engine.is_allowed("10.10.1.10") is True
    assert engine.is_allowed("10.10.1.5") is False
    assert engine.is_allowed("ldap://10.10.1.5:389") is False
    assert engine.is_allowed("::ffff:10.10.1.5") is False
    assert engine.is_allowed("10.10.99.42") is False
    assert engine.is_allowed("10.20.0.15") is True
    assert engine.is_allowed("dc-prod.lab.local") is False
    assert engine.is_allowed("192.168.1.1") is False

    ip, dec = guard_network_target("10.10.1.10", None, caller="test_probe")
    assert ip is None and dec is not None and dec.allowed is False
    assert ScopeEngine(tmp_path / "missing.txt").is_allowed("10.10.1.10") is False

    dns_map = {"safe.lab.local": ["10.10.1.30"], "bad.lab.local": ["10.10.1.30", "10.10.99.9"]}
    dns_scope = ScopeEngine(
        allowlist=["10.10.0.0/16", "*.lab.local"],
        denylist=["10.10.99.0/24"],
        dns_resolver=lambda h: dns_map.get(h, []),
    )
    assert dns_scope.resolve_and_validate("safe.lab.local")[0] == "10.10.1.30"
    assert dns_scope.resolve_and_validate("bad.lab.local")[0] is None
    with pytest.raises(ScopeViolationError):
        dns_scope.assert_allowed("bad.lab.local", resolve_dns=True, caller="test")

    ev_p = tmp_path / "scope_audit.json"
    meta = engine.export_audit_evidence(ev_p)
    assert ev_p.exists() and len(meta["sha256"]) == 64
    assert hashlib.sha256(ev_p.read_bytes()).hexdigest() == meta["sha256"]


def test_guardrails_block_all_prohibited_categories_and_ast_audit(tmp_path: Path) -> None:
    for banned in (
        "credential_extraction_or_hash_dumping",
        "password_cracking",
        "live_ntlm_relay_execution",
        "authentication_coercion",
        "dcsync_execution",
        "llmnr_nbtns_ipv6_poisoning",
        "auto_da_compromise_destructive_or_persistence",
        "trigger_petitpotam",
        "execute_dcsync_test",
    ):
        with pytest.raises(GuardrailViolationError):
            assert_capability_allowed(banned, mode="advanced")

    bad_dir = tmp_path / "bad_mod"
    bad_dir.mkdir()
    (bad_dir / "bad.py").write_text("import impacket.secretsdump\ndef run_dcsync(): pass\n", encoding="utf-8")
    assert len(scan_module_sources_for_violations([bad_dir])) >= 2

    ev_p = tmp_path / "guardrails.json"
    rep = verify_guardrails(out_path=ev_p)
    assert rep["passed"] is True and rep["violation_count"] == 0
    assert ev_p.exists() and len(rep["sha256"]) == 64


def test_vault_dpapi_and_secret_redaction_roundtrip() -> None:
    vault = CredentialVault()
    vault.store_password("svc_ro", "Sup3rS3cret!LabOnly", domain="LAB")
    assert vault.get_password("unit_test") == "Sup3rS3cret!LabOnly"
    assert vault.audit_trail and "Sup3rS3cret!LabOnly" not in json.dumps(vault.audit_trail)

    ntlm = "aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0"
    payload = {
        "note": f"ldap://svc:UriSecret@dc01.lab.local Authorization: Bearer tok123 hash={ntlm} Sup3rS3cret!LabOnly",
        "client_secret": "raw-client-secret",
        "private_key": "-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----",
        "password_policy": {"min_length": 14, "lockout_threshold": 5, "password_age_days": 45},
    }
    ok_raw, hits_raw = verify_no_unredacted_secrets(payload, extra_secrets=["Sup3rS3cret!LabOnly"])
    assert ok_raw is False and len(hits_raw) >= 3

    clean = vault.redact_obj(payload)
    ok_clean, hits_clean = vault.verify_redacted(clean)
    assert ok_clean is True, hits_clean
    assert "Sup3rS3cret!LabOnly" not in json.dumps(clean)
    assert "UriSecret" not in json.dumps(clean)
    assert "aad3b435b51404eeaad3b435b51404ee" not in json.dumps(clean)
    assert clean["password_policy"]["min_length"] == 14


def test_schema_catalog_consulting_fields_database_and_evidence(tmp_path: Path) -> None:
    f = Finding(
        finding_id="TIRAD-ACL-DCSYNC",
        module="",
        title="Non-Tier-0 Principal Holds DCSync Replication ACL Pair",
        asset="lab.local",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        evidence={"principal": "LAB\\svc_sync", "rights": ["DS-Replication-Get-Changes", "DS-Replication-Get-Changes-All"], "note": "Authorization: Bearer leakme", "cwe": "CWE-732", "cvss": 9.8},
        status=FindingStatus.FAIL,
        evidence_state=EvidenceState.OBSERVED,
        zone="tier0",
        risk_score_10=9.6,
        risk_band="Critical",
    )
    enrich_findings(
        [f],
        attack_paths={"paths": [{"path_id": "AP-0001", "hops": [{"evidence_ref": "TIRAD-ACL-DCSYNC"}]}]},
    )
    assert f.attack_path_ref == "AP-0001"
    assert f.cwe == "CWE-732" and f.cvss == 9.8
    assert f.effort == "Quick Win" and f.owner_team and f.likelihood == "High" and f.references

    repo = EvidenceRepository(tmp_path / "ev_repo")
    stats = repo.ingest_findings([f], engagement_id="ENG-P1", assessment_mode="unauth")
    assert stats["stored_objects"] == 1
    assert "leakme" not in json.dumps(f.evidence)

    dod_ok, missing = validate_finding_dod(f)
    assert dod_ok is True, f"Missing DoD fields: {missing}"
    assert set(REQUIRED_FINDING_FIELDS).issubset(set(f.to_dict().keys()))

    ok_int, errs = repo.verify_integrity()
    assert ok_int is True and errs == []

    with pytest.raises(EvidenceIntegrityError):
        repo._safe_object_path("../escape")

    manifest = repo.export_manifest(tmp_path / "ev_manifest.json", engagement_id="ENG-P1", zip_path=tmp_path / "ev.zip")
    assert Path(manifest["manifest_json"]).exists()
    assert Path(manifest["bundle_zip"]).exists()
    with zipfile.ZipFile(manifest["bundle_zip"], "r") as zf:
        assert "evidence_manifest.json" in zf.namelist()

    blob = next((tmp_path / "ev_repo" / "objects").iterdir())
    blob.write_bytes(b"{}")
    ok_tampered, errs_tampered = repo.verify_integrity()
    assert ok_tampered is False and len(errs_tampered) == 1

    report = ScanReport(
        engagement_id="ENG-P1",
        scope_summary="10.10.0.0/16",
        findings=[f],
        assets=[{"ip": "10.10.0.10", "hostname": "dc01.lab.local", "zone": "tier0", "criticality": "Critical", "open_ports": [88, 389, 636]}],
        attack_paths={"paths": [{"path_id": "AP-0001", "entry_principal": "LAB\\svc_sync", "tier0_target": "Domain Admins", "hop_count": 1, "evidence_state": "validated", "risk_weight": 9.6, "hops": []}]},
    )
    db_p = tmp_path / "tirad.db"
    assert init_db(db_p) == 2
    assert init_db(db_p) == 2
    run_id = record_run(
        db_p,
        engagement_id=report.engagement_id,
        scope_summary=report.scope_summary,
        assessment_mode="unauth",
        tool_version=__version__,
        findings=report.findings,
        assets=report.assets,
        attack_paths=report.attack_paths,
        report_sha256=report.content_sha256(),
    )
    record_audit_event(db_p, "core_verified", "ok", run_id=run_id)
    st = db_stats(db_p)
    assert st["counts"]["engagements"] == 1
    assert st["counts"]["findings"] == 1
    assert st["counts"]["attack_paths"] == 1
    assert st["counts"]["assets"] == 1
    assert st["counts"]["audit_events"] == 2
    assert report.summary_counts()["observed"] == 1


def test_validation_corroboration_conflict_staleness_and_precision() -> None:
    now = datetime(2026, 12, 30, 12, 0, 0, tzinfo=timezone.utc)
    f_corrob = Finding(
        finding_id="TIRNET-SMB-001", module="TIRNET-SMB", title="SMB Signing Off",
        asset="dc01.lab.local", severity=Severity.HIGH, confidence=Confidence.HIGH,
        status=FindingStatus.FAIL, evidence={"detection_methods": ["smb2_negotiate", "gpo_policy"], "timestamp_utc": now.isoformat()},
    )
    f_single = Finding(
        finding_id="TIRAD-KRB-001", module="TIRAD-KRB", title="SPN",
        asset="lab.local", severity=Severity.HIGH, confidence=Confidence.HIGH,
        status=FindingStatus.FAIL, evidence={"detection_method": "ad_attr", "timestamp_utc": now.isoformat()},
    )
    f_conflict_a = Finding(
        finding_id="TIRAD-LDAP-002", module="TIRAD-LDAP", title="LDAP Signing Off",
        asset="dc02.lab.local", severity=Severity.HIGH, confidence=Confidence.HIGH,
        status=FindingStatus.FAIL, evidence={"ldap_signing_required": False, "timestamp_utc": now.isoformat()},
    )
    f_conflict_b = Finding(
        finding_id="TIRAD-LDAP-002", module="TIRAD-LDAP", title="LDAP Signing On",
        asset="dc02.lab.local", severity=Severity.INFO, confidence=Confidence.HIGH,
        status=FindingStatus.VERIFIED_PASS, evidence={"ldap_signing_required": True, "timestamp_utc": now.isoformat()},
    )
    f_very_stale = Finding(
        finding_id="TIRAD-POSTURE-008", module="TIRAD-POSTURE", title="krbtgt stale",
        asset="lab.local", severity=Severity.HIGH, confidence=Confidence.HIGH,
        status=FindingStatus.FAIL, evidence={"timestamp_utc": (now - timedelta(days=75)).isoformat()},
    )
    f_mild_stale = Finding(
        finding_id="TIRNET-TLS-001", module="TIRNET-TLS", title="TLS weak",
        asset="app.lab.local", severity=Severity.HIGH, confidence=Confidence.HIGH,
        status=FindingStatus.FAIL, evidence={"detection_methods": ["tls_handshake", "config"], "timestamp_utc": (now - timedelta(days=40)).isoformat()},
    )
    _, summary = validate_findings(
        [f_corrob, f_single, f_conflict_a, f_conflict_b, f_very_stale, f_mild_stale],
        max_evidence_age_days=30,
        now_utc=now,
    )
    assert f_corrob.evidence_state == EvidenceState.VALIDATED
    assert f_single.evidence_state == EvidenceState.OBSERVED
    assert f_conflict_a.evidence_state == EvidenceState.INFERRED
    assert f_conflict_b.evidence_state == EvidenceState.INFERRED
    assert f_very_stale.evidence_state == EvidenceState.INFERRED
    assert f_mild_stale.evidence_state == EvidenceState.OBSERVED
    assert summary["conflicted_count"] == 2 and summary["stale_count"] == 2

    # Corroboration precision check
    f_pw = Finding(finding_id="TIRAD-POSTURE-002", module="TIRAD-POSTURE", title="Weak PW", asset="lab.local", severity=Severity.HIGH, confidence=Confidence.HIGH, status=FindingStatus.FAIL, evidence={"detection_method": "ad_policy"})
    f_ldap_dc1 = Finding(finding_id="TIRAD-LDAP-002", module="TIRAD-LDAP", title="LDAP dc01", asset="ldap://dc01.lab.local:389", severity=Severity.HIGH, confidence=Confidence.HIGH, status=FindingStatus.FAIL, evidence={"hostname": "dc01.lab.local", "ldap_signing_required": False})
    f_ldap_dc2 = Finding(finding_id="TIRAD-LDAP-002", module="TIRAD-LDAP", title="LDAP dc02", asset="ldap://dc02.lab.local:389", severity=Severity.HIGH, confidence=Confidence.HIGH, status=FindingStatus.FAIL, evidence={"hostname": "dc02.lab.local", "ldap_signing_required": False})
    f_ntlm = Finding(finding_id="TIRNET-NTLM-002", module="TIRNET-NTLM", title="NTLM", asset="domain-internal-network", severity=Severity.CRITICAL, confidence=Confidence.HIGH, status=FindingStatus.FAIL, evidence_state=EvidenceState.INFERRED, evidence={"ldap_signing_or_cbt_gaps": [{"host": "dc01.lab.local"}], "detection_method": "passive_cross_module_correlation"})
    validate_findings([f_pw, f_ldap_dc1, f_ldap_dc2, f_ntlm])
    assert f_pw.evidence_state == EvidenceState.OBSERVED
    # Under E31 strict source independence, derived NTLM correlation must NOT circularly inflate LDAP to validated.
    assert f_ldap_dc1.evidence_state == EvidenceState.OBSERVED
    assert f_ldap_dc2.evidence_state == EvidenceState.OBSERVED


def test_business_risk_scoring_compliance_and_control_cap() -> None:
    def _mk(fid: str, zone: str, ev_state: EvidenceState, metrics: dict | None = None, cvss: float = 8.0) -> Finding:
        ev: dict = {"cvss": cvss}
        if metrics:
            ev["attack_path_metrics"] = metrics
        return Finding(finding_id=fid, module="TIRAD-ACL", title=fid, asset=f"{zone}-host", severity=Severity.HIGH, confidence=Confidence.HIGH, status=FindingStatus.FAIL, evidence_state=ev_state, zone=zone, evidence=ev)

    f_t0 = _mk("F-T0-CP", "tier0", EvidenceState.VALIDATED, {"path_count": 4, "shortest_hop_count": 1, "chokepoint_ids": ["CP-0001"], "is_chokepoint": True})
    f_corp = _mk("F-CORP-NP", "corp_user", EvidenceState.INFERRED)
    f_t0_np = _mk("F-T0-NP", "tier0", EvidenceState.OBSERVED)
    ap = {"chokepoints": [{"chokepoint_id": "CP-0001", "paths_broken_if_remediated": 4}]}
    _, summary = score_findings_business_risk([f_t0, f_corp, f_t0_np], attack_paths=ap)
    assert f_t0.risk_score_10 > f_t0_np.risk_score_10 > f_corp.risk_score_10
    assert summary["top_prioritized_findings"][0]["finding_id"] == "F-T0-CP"

    f_bkp = Finding(finding_id="TIRNET-SMB-001", module="TIRNET-SMB", title="SMB Signing Off", asset="veeam-bkp01.corp.local", severity=Severity.HIGH, confidence=Confidence.HIGH, status=FindingStatus.FAIL, zone="backup", evidence={"cvss": 7.5})
    enrich_findings_with_compliance([f_bkp])
    fws = {c["framework"] for c in f_bkp.compliance}
    assert "ISO 27001:2022" in fws and "DPDP Act 2023" in fws

    f_ctrl = _mk("F-CTRL", "tier0", EvidenceState.VALIDATED, cvss=8.0)
    score_findings_business_risk(
        [f_ctrl],
        global_compensating_controls=["mfa_enforced", "network_segmentation", "edr_monitored", "privileged_access_workstation", "smb_signing_enforced", "ldap_channel_binding"],
    )
    assert f_ctrl.evidence["business_risk"]["factors"]["compensating_reduction"] == MAX_COMPENSATING_REDUCTION
    assert f_ctrl.risk_score_10 > 0.0


def test_freshness_baseline_coverage_benchmarks_plugins_doctor_and_telemetry(tmp_path: Path) -> None:
    now = datetime(2026, 12, 30, 12, 0, 0, tzinfo=timezone.utc)
    f_net_stale = Finding(
        finding_id="TIRNET-SVC-001", module="TIRNET-SVC", title="RDP", asset="h1",
        severity=Severity.HIGH, confidence=Confidence.HIGH, status=FindingStatus.FAIL,
        evidence_state=EvidenceState.VALIDATED,
        evidence={"source_timestamp_utc": (now - timedelta(days=10)).isoformat(), "engagement_config_id": "OTHER"},
    )
    f_trust_fresh = Finding(
        finding_id="TIRAD-TRUST-001", module="TIRAD-TRUST", title="Trust", asset="d1",
        severity=Severity.HIGH, confidence=Confidence.HIGH, status=FindingStatus.FAIL,
        evidence_state=EvidenceState.OBSERVED,
        evidence={"source_timestamp_utc": (now - timedelta(days=20)).isoformat()},
    )
    _, fr_sum = apply_evidence_freshness_policies([f_net_stale, f_trust_fresh], engagement_config_id="CURR", now_utc=now)
    assert fr_sum["stale_count"] == 1 and fr_sum["config_mismatch_count"] == 1
    assert f_net_stale.confidence == Confidence.MEDIUM and f_net_stale.evidence_state == EvidenceState.INFERRED
    assert f_trust_fresh.confidence == Confidence.HIGH

    diff = compare_assessments(
        {"engagement_id": "CURR", "findings": [{"fingerprint": "fp2", "finding_id": "B", "status": "Fail", "severity": "Critical", "title": "B", "asset": "y"}], "attack_paths": {"paths": [{"path_summary": "p2"}]}, "metadata": {"risk_summary": {"max_risk_10": 7.0, "average_fail_risk_10": 7.0}}},
        {"engagement_id": "BASE", "findings": [{"fingerprint": "fp1", "finding_id": "A", "status": "Fail", "severity": "High", "title": "A", "asset": "x"}], "attack_paths": {"paths": [{"path_summary": "p1"}]}, "metadata": {"risk_summary": {"max_risk_10": 9.0, "average_fail_risk_10": 8.0}}},
        previously_resolved_fps={"fp2"},
    )
    assert diff["counts"]["resolved_findings"] == 1 and diff["counts"]["reopened_findings"] == 1
    assert diff["risk_delta"]["max_risk_delta"] == -2.0

    cov = compute_detection_coverage(ad_data={}, snap_data={}, ad_summary={}, net_summary={})
    assert cov["coverage_score_pct"] == 0.0 and cov["blind_spots_count"] >= 10

    bench = evaluate_benchmarks([f_net_stale])
    assert any(c["status"] == "non_compliant" and c["control_id"] == "18.10.57.3.3.2" for c in bench["controls"])
    assert any(c["status"] == "not_assessed" and c["control_id"] == "AD-1.1" for c in bench["controls"])

    reg = build_default_plugin_registry()
    assert "remediation_simulator" in reg.discover_capabilities()
    with pytest.raises(GuardrailViolationError):
        reg.register(PluginManifest(plugin_id="bad_dcsync_exec", name="bad", version="1.0.0", capabilities=("dcsync_execution",)), lambda p: {})
    reg.register(PluginManifest(plugin_id="slow", name="slow", version="1.0.0", capabilities=("demo",), timeout_seconds=0.1), lambda p: (time.sleep(0.5), {})[1])
    with pytest.raises(TimeoutError):
        reg.execute("slow", {})

    doc = run_doctor(output_dir=tmp_path)
    assert doc["overall_healthy"] is True and doc["checks_failed"] == 0

    tel = PerfTelemetry()
    assert tel.measure("add", lambda: 2 + 2) == 4
    assert tel.summary()["stages"][0]["stage"] == "add"
    ckpt = JobCheckpoint(tmp_path / "ckpt.json")
    assert ckpt.pending(["a", "b", "a"]) == ["a", "b"]
    ckpt.mark_done(["a"])
    assert JobCheckpoint(tmp_path / "ckpt.json").pending(["a", "b"]) == ["b"]
    tok = CancellationToken()
    tok.cancel()
    with pytest.raises(RuntimeError, match="cancelled"):
        tok.check()
    ig = IncrementalGraphBuilder(max_edges=100)
    assert ig.add_batch([{"source": "u1", "relation": "R", "target": "t1"}, {"source": "u1", "relation": "R", "target": "t1"}]) == 1


def test_utility_cli_commands(tmp_path: Path) -> None:
    ver = subprocess.run([sys.executable, "-m", "tirad", "--version"], cwd=ROOT, capture_output=True, text=True, check=True)
    assert f"TIRad v{__version__}" in ver.stdout
    gr = subprocess.run([sys.executable, "-m", "tirad", "--check-guardrails", "--evidence-out", str(tmp_path / "gr.json")], cwd=ROOT, capture_output=True, text=True, check=True)
    assert json.loads(gr.stdout)["passed"] is True
    sc = subprocess.run([sys.executable, "-m", "tirad", "--allow", "10.10.0.0/16", "--deny", "10.10.99.5", "--check-targets", "10.10.1.10", "10.10.99.5"], cwd=ROOT, capture_output=True, text=True)
    assert sc.returncode == 1 and json.loads(sc.stdout)["summary"]["blocked_count"] == 1
    db_res = subprocess.run([sys.executable, "-m", "tirad", "--init-db", str(tmp_path / "cli.db")], cwd=ROOT, capture_output=True, text=True, check=True)
    assert json.loads(db_res.stdout)["schema_version"] == 2
    dproc = subprocess.run([sys.executable, "-m", "tirad", "--doctor", "--json"], cwd=ROOT, capture_output=True, text=True, check=True)
    assert json.loads(dproc.stdout)["overall_healthy"] is True
    pproc = subprocess.run([sys.executable, "-m", "tirad", "--list-plugins", "--json"], cwd=ROOT, capture_output=True, text=True, check=True)
    assert "gpo_deep" in json.loads(pproc.stdout)["capabilities"]
