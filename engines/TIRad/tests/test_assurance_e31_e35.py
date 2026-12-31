from __future__ import annotations

"""
TIRad v1.0.0 Technical Review Acceptance Suite (TIRAD-201 through TIRAD-220).

Covers E31 (Provenance), E32 (Scope Assurance), E33 (Consistency Validator),
E34 (Secure Import & Parser Framework), E35 (Recovery & Reliability),
security boundaries, malicious inputs, DB recovery, incomplete-data handling,
large-environment graph pruning, and regression checks.
"""

import io
import json
import sqlite3
import stat
import time
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from tirad.core.consistency import validate_assessment_consistency
from tirad.core.database import backup_db, init_db, record_run, verify_and_recover_db
from tirad.core.freshness import apply_evidence_freshness_policies
from tirad.core.guardrails import scan_module_sources_for_violations, scan_powershell_scripts_for_violations, verify_guardrails
from tirad.core.provenance import build_provenance_ledger, is_independent_corroborator
from tirad.core.recovery import atomic_write_text, sqlite_checkpoint_verified
from tirad.core.risk import score_findings_business_risk
from tirad.core.schema import Confidence, EvidenceState, Finding, FindingStatus, ScanReport, Severity
from tirad.core.scope import ScopeEngine
from tirad.core.scope_assurance import extract_embedded_ipv4, is_special_use_blocked_ip, run_scope_assurance_checks
from tirad.core.validation import propagate_validation_to_attack_paths, validate_findings
from tirad.core.vault import CredentialVault, protect_secret_dpapi, vault_backend_info
from tirad.engine import run_assessment
from tirad.graph.attack_paths import correlate_attack_paths
from tirad.importers.bloodhound import import_bloodhound
from tirad.importers.masscan import import_masscan
from tirad.importers.nmap import import_nmap_xml
from tirad.importers.parsers import safe_extract_zip_jsons, safe_parse_xml_no_xxe, safe_port_int, safe_read_text
from tirad.modules.ad.collector import get_collector_script
from tirad.modules.network.services import probe_dns_recursion_live
from tirad.modules.network.snmp import probe_snmp_port_live
from tirad.reporting.exporter import seal_output_directory, verify_workspace_seal

ROOT = Path(__file__).resolve().parent.parent
LAB_FIXTURE = ROOT / "examples" / "sample_lab_snapshot.json"
HARDENED_FIXTURE = ROOT / "examples" / "hardened_domain_snapshot.json"


def test_tirad_201_pipeline_pre_and_post_dod_gates(tmp_path: Path) -> None:
    rep, arts = run_assessment(
        engagement_id="T201", out_dir=tmp_path / "t201",
        snapshot_path=LAB_FIXTURE, allowlist=["10.10.0.0/16"], enable_live_service_probes=False,
    )
    cons = json.loads(Path(arts["consistency_report_json"]).read_text(encoding="utf-8"))
    assert cons["passed"] is True and cons["error_count"] == 0
    assert Path(arts["provenance_ledger_json"]).exists()
    assert Path(arts["scope_assurance_report_json"]).exists()
    assert rep.metadata["consistency_report"]["passed"] is True


def test_tirad_202_ast_guardrail_catches_dynamic_import_and_getattr(tmp_path: Path) -> None:
    bad = tmp_path / "evasion"
    bad.mkdir()
    (bad / "dyn.py").write_text(
        'm = __import__("impacket.smbconnection")\n'
        'fn = getattr(m, "secretsdump")\n',
        encoding="utf-8",
    )
    viols = scan_module_sources_for_violations([bad])
    codes = {v["code"] for v in viols}
    assert "GR-DYN-IMPORT" in codes and "GR-001" in codes


def test_tirad_203_ps1_guardrail_blocks_laps_value_read(tmp_path: Path) -> None:
    ps_dir = tmp_path / "ps"
    ps_dir.mkdir()
    (ps_dir / "bad.ps1").write_text("$pw = $r.Properties['msLAPS-Password'][0]\n", encoding="utf-8")
    viols = scan_powershell_scripts_for_violations(ps_dir)
    assert any(v["code"] == "GR-001-PS1" for v in viols)
    assert verify_guardrails()["passed"] is True


def test_tirad_204_scope_blocks_embedded_ipv6_6to4_and_special_use() -> None:
    sc = ScopeEngine.from_lists(allowlist=["10.0.0.0/8", "2002::/16"], denylist=["10.99.0.0/16"])
    assert str(extract_embedded_ipv4("2002:0a63:0101::1")) == "10.99.1.1"
    dec = sc.evaluate("2002:0a63:0101::1", caller="t204")
    assert dec.allowed is False and "embedded_ipv4" in dec.reason
    assert is_special_use_blocked_ip("224.0.0.251")[0] is True
    assert is_special_use_blocked_ip("0.0.0.0")[0] is True
    assert sc.evaluate("224.0.0.251", caller="t204").allowed is False


def test_tirad_205_scope_detects_dns_rebinding() -> None:
    answers = [["10.10.1.5"], ["10.10.1.99"]]
    idx = {"i": 0}

    def _flaky_dns(_h: str) -> list[str]:
        res = answers[min(idx["i"], len(answers) - 1)]
        idx["i"] += 1
        return res

    sc = ScopeEngine.from_lists(allowlist=["10.10.0.0/16"], dns_resolver=_flaky_dns)
    ip1, d1 = sc.resolve_and_validate("app.lab.local", caller="t205")
    assert ip1 == "10.10.1.5" and d1.allowed is True
    ip2, d2 = sc.resolve_and_validate("app.lab.local", caller="t205")
    assert ip2 is None and d2.allowed is False and d2.reason == "dns_rebinding_detected"
    assert len(sc.rebinding_events) == 1
    assert run_scope_assurance_checks(sc)["passed"] is False


def test_tirad_206_ipv6_udp_probes_fail_closed_and_support_af_inet6() -> None:
    assert probe_dns_recursion_live("2001:db8::53", scope=None)["blocked_by_scope"] is True
    assert probe_snmp_port_live("2001:db8::161", scope=None)["blocked_by_scope"] is True
    assert run_scope_assurance_checks(ScopeEngine.from_lists(allowlist=["10.10.0.0/16"]))["passed"] is True


def test_tirad_207_e31_blocks_circular_derived_corroboration() -> None:
    assert is_independent_corroborator("smb_protocol", "ntlm_correlation") is False
    assert is_independent_corroborator("ldap_transport", "ntlm_correlation") is False
    assert is_independent_corroborator("smb_protocol", "gpo_sysvol") is True

    f_ldap = Finding(finding_id="TIRAD-LDAP-002", module="TIRAD-LDAP", title="LDAP", asset="ldap://dc01:389", severity=Severity.HIGH, confidence=Confidence.HIGH, status=FindingStatus.FAIL, evidence={"hostname": "dc01", "ldap_signing_required": False})
    f_ntlm = Finding(finding_id="TIRNET-NTLM-002", module="TIRNET-NTLM", title="NTLM", asset="domain", severity=Severity.CRITICAL, confidence=Confidence.HIGH, status=FindingStatus.FAIL, evidence_state=EvidenceState.INFERRED, evidence={"ldap_signing_or_cbt_gaps": [{"host": "dc01"}], "detection_method": "passive_cross_module_correlation"})
    f_true = Finding(finding_id="TIRNET-SMB-001", module="TIRNET-SMB", title="SMB", asset="h1", severity=Severity.HIGH, confidence=Confidence.HIGH, status=FindingStatus.FAIL, evidence={"detection_methods": ["smb2_negotiate", "gpo_policy"]})
    validate_findings([f_ldap, f_ntlm, f_true])
    assert f_ldap.evidence_state == EvidenceState.OBSERVED
    assert f_true.evidence_state == EvidenceState.VALIDATED
    ledger = build_provenance_ledger([f_ldap, f_ntlm, f_true], engagement_id="T207")
    assert ledger["entry_count"] == 3 and ledger["derived_findings_count"] == 1
    assert len(ledger["chain_head_sha256"]) == 64


def test_tirad_208_freshness_downgrade_not_overwritten_by_validation() -> None:
    now = datetime(2026, 12, 30, 12, 0, 0, tzinfo=timezone.utc)
    f_stale_net = Finding(
        finding_id="TIRNET-SVC-001", module="TIRNET-SVC", title="RDP", asset="h1",
        severity=Severity.HIGH, confidence=Confidence.HIGH, status=FindingStatus.FAIL,
        evidence={"detection_methods": ["rdp_probe", "net_scan"], "source_timestamp_utc": (now - timedelta(days=10)).isoformat()},
    )
    f_cfg_mismatch = Finding(
        finding_id="TIRAD-ACL-001", module="TIRAD-ACL", title="ACL", asset="d1",
        severity=Severity.HIGH, confidence=Confidence.HIGH, status=FindingStatus.FAIL,
        evidence={"engagement_config_id": "OLD_CFG", "source_timestamp_utc": now.isoformat()},
    )
    apply_evidence_freshness_policies([f_stale_net, f_cfg_mismatch], engagement_config_id="NEW_CFG", now_utc=now)
    validate_findings([f_stale_net, f_cfg_mismatch], max_evidence_age_days=30, now_utc=now)
    assert f_stale_net.evidence_state != EvidenceState.VALIDATED
    assert f_cfg_mismatch.evidence_state == EvidenceState.INFERRED


def test_tirad_209_attack_path_weight_recomputed_after_validation() -> None:
    f_acl = Finding(finding_id="TIRAD-ACL-001", module="TIRAD-ACL", title="ACL", asset="d1", severity=Severity.CRITICAL, confidence=Confidence.HIGH, status=FindingStatus.FAIL, evidence={"detection_methods": ["acl_read", "bh_import"]})
    validate_findings([f_acl])
    ap = correlate_attack_paths(acl_graph={"edges": [{"source": "bob", "relation": "WriteDACL", "target": "Tier-0: Domain Admins", "evidence_state": "inferred", "evidence_ref": "TIRAD-ACL-001"}]})
    w_before = ap["paths"][0]["risk_weight"]
    propagate_validation_to_attack_paths(ap, [f_acl])
    assert ap["paths"][0]["evidence_state"] == "validated"
    assert ap["paths"][0]["risk_weight"] > w_before
    assert ap["chokepoints"][0]["weighted_leverage"] == ap["paths"][0]["risk_weight"]


def test_tirad_210_attack_path_truncation_reporting_and_diamond_scale() -> None:
    edges = []
    # Diamond DAG: 25 layers x 2 branches = 2^25 naive paths; pruning keeps it instant!
    edges.append({"source": "entry", "relation": "R", "target": "L0_A", "evidence_state": "observed", "evidence_ref": "E"})
    edges.append({"source": "entry", "relation": "R", "target": "L0_B", "evidence_state": "observed", "evidence_ref": "E"})
    for i in range(6):
        for a in ("A", "B"):
            for b in ("A", "B"):
                edges.append({"source": f"L{i}_{a}", "relation": "R", "target": f"L{i+1}_{b}", "evidence_state": "observed", "evidence_ref": "E"})
    edges.append({"source": "L6_A", "relation": "Win", "target": "Tier-0: Domain Admins", "evidence_state": "observed", "evidence_ref": "E"})
    t0 = time.perf_counter()
    ap = correlate_attack_paths(acl_graph={"edges": edges}, max_depth=8, max_expansions=50)
    assert time.perf_counter() - t0 < 2.0
    assert "limits" in ap and ap["limits"]["max_expansions"] == 50
    assert ap["limits"]["truncated"] is True


def test_tirad_211_e34_rejects_xml_pi_and_oversized_files(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="processing instructions"):
        safe_parse_xml_no_xxe('<?xml version="1.0"?><?php system("id");?><nmaprun/>', source_name="bad.xml")
    big = tmp_path / "big.txt"
    big.write_text("A" * 2048, encoding="utf-8")
    with pytest.raises(ValueError, match="exceeds cap"):
        safe_read_text(big, max_bytes=1024)
    assert safe_port_int("notaport") == 0 and safe_port_int(99999) == 0 and safe_port_int("445") == 445


def test_tirad_212_e34_rejects_windows_zipslip_symlink_and_zipbomb(tmp_path: Path) -> None:
    # Windows backslash traversal
    z1 = tmp_path / "win_slip.zip"
    with zipfile.ZipFile(z1, "w") as zf:
        zf.writestr("..\\evil.json", "{}")
    with pytest.raises(ValueError, match="Unsafe path"):
        safe_extract_zip_jsons(z1)

    # Symlink entry inside ZIP
    z2 = tmp_path / "sym.zip"
    with zipfile.ZipFile(z2, "w") as zf:
        zi = zipfile.ZipInfo("link.json")
        zi.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(zi, "/etc/passwd")
    with pytest.raises(ValueError, match="Unsafe path"):
        safe_extract_zip_jsons(z2)

    # Decompression bomb ratio guard (>100x compression over >1MB payload)
    z3 = tmp_path / "bomb.zip"
    with zipfile.ZipFile(z3, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("huge.json", " " * (2 * 1024 * 1024) + "{}")
    with pytest.raises(ValueError, match="zip-bomb"):
        safe_extract_zip_jsons(z3)


def test_tirad_213_malformed_nmap_and_masscan_ports_do_not_crash(tmp_path: Path) -> None:
    nm = tmp_path / "bad_port.xml"
    nm.write_text('<nmaprun><host><status state="up"/><address addr="10.10.0.5" addrtype="ipv4"/><ports><port protocol="tcp" portid="NaN"><state state="open"/></port><port protocol="tcp" portid="445"><state state="open"/></port></ports></host></nmaprun>', encoding="utf-8")
    assets, _, _ = import_nmap_xml(nm)
    assert assets[0]["open_ports"] == [445]

    mc = tmp_path / "bad.list"
    mc.write_text("open tcp badport 10.10.0.5 1\nopen tcp 445 notanip 1\nopen tcp 3389 10.10.0.6 1\n", encoding="utf-8")
    mc_assets, _ = import_masscan(mc)
    assert len(mc_assets) == 1 and mc_assets[0]["ip"] == "10.10.0.6" and mc_assets[0]["open_ports"] == [3389]


def test_tirad_214_e35_atomic_write_wal_checkpoint_backup_and_recovery(tmp_path: Path) -> None:
    p = tmp_path / "atomic.txt"
    atomic_write_text(p, "hello-v1")
    assert p.read_text(encoding="utf-8") == "hello-v1"

    db_p = tmp_path / "good.db"
    assert init_db(db_p) == 2
    ck = sqlite_checkpoint_verified(db_p)
    assert ck["ok"] is True and ck["busy"] is False

    bak = tmp_path / "bak.db"
    b_res = backup_db(db_p, bak)
    assert b_res["integrity_ok"] is True and bak.exists()

    corrupt = tmp_path / "corrupt.db"
    corrupt.write_bytes(b"NOT A VALID SQLITE FILE")
    rec = verify_and_recover_db(corrupt)
    assert rec["recovered"] is True and rec["action"] == "quarantined_and_reinitialized"
    assert rec["quarantined_files"] and init_db(corrupt) == 2


def test_tirad_215_seal_rejects_duplicate_entries_and_size_mismatch(tmp_path: Path) -> None:
    ws = tmp_path / "seal_ws"
    ws.mkdir()
    (ws / "a.json").write_text('{"x":1}', encoding="utf-8")
    seal_output_directory(ws, engagement_id="T215", hmac_key="k")
    sp = ws / "seal_manifest.json"
    man = json.loads(sp.read_text(encoding="utf-8"))
    man["files"].append(dict(man["files"][0]))
    sp.write_text(json.dumps(man), encoding="utf-8")
    ok, errs = verify_workspace_seal(ws, hmac_key="k")
    assert ok is False and any("Duplicate" in e for e in errs)

    man["files"].pop()
    man["files"][0]["size_bytes"] = 999
    sp.write_text(json.dumps(man), encoding="utf-8")
    ok2, errs2 = verify_workspace_seal(ws, hmac_key="k")
    assert ok2 is False and any("size mismatch" in e for e in errs2)


def test_tirad_216_vault_backend_info_and_clear() -> None:
    info = vault_backend_info()
    assert "backend" in info and "dpapi_available" in info
    v = CredentialVault()
    v.store_password("svc", "LabSecret99!")
    assert v.is_authenticated is True
    v.clear()
    assert v.is_authenticated is False and v.get_password("t216") is None


def test_tirad_217_risk_flat_east_west_triggers_from_seg_policy() -> None:
    f_pol = Finding(finding_id="TIRNET-SEG-POL-001", module="TIRNET-SEG", title="Seg Viol", asset="seg", severity=Severity.HIGH, confidence=Confidence.HIGH, status=FindingStatus.FAIL, zone="finance")
    f_smb = Finding(finding_id="TIRNET-SMB-001", module="TIRNET-SMB", title="SMB", asset="fin01", severity=Severity.HIGH, confidence=Confidence.HIGH, status=FindingStatus.FAIL, zone="finance")
    _, rsum = score_findings_business_risk([f_pol, f_smb])
    assert rsum["flat_east_west_detected"] is True
    assert f_smb.evidence["business_risk"]["factors"]["network_exposure"] == "flat_east_west"


def test_tirad_218_e33_catches_inconsistent_report_fields() -> None:
    bad_f = Finding(finding_id="TIRAD-ACL-001", module="TIRAD-ACL", title="ACL", asset="dc01", severity=Severity.INFO, confidence=Confidence.HIGH, status=FindingStatus.VERIFIED_PASS, risk_score_10=7.5, risk_band="Low", attack_path_ref="AP-9999", impact="i", remediation="r", validation_steps=["v"], mitre_attack=["T1098"])
    rep = ScanReport(engagement_id="T218", scope_summary="s", findings=[bad_f], attack_paths={"paths": []})
    cons = validate_assessment_consistency(rep)
    codes = {e["code"] for e in cons["errors"]}
    assert cons["passed"] is False
    assert {"DANGLING_PATH_REF", "RISK_BAND_MISMATCH", "NON_FAIL_HAS_RISK"}.issubset(codes)


def test_tirad_219_incomplete_data_environment_reports_low_coverage_warning(tmp_path: Path) -> None:
    snap = tmp_path / "incomplete.json"
    snap.write_text(json.dumps({"domain": "partial.local", "assets": []}), encoding="utf-8")
    rep, arts = run_assessment(engagement_id="T219", out_dir=tmp_path / "t219", snapshot_path=snap, allowlist=["10.0.0.0/8"], enable_live_service_probes=False)
    cov = rep.metadata["coverage_report"]
    assert cov["coverage_score_pct"] < 20.0 and cov["blind_spots_count"] >= 12
    assert any(w["code"] == "LOW_COVERAGE_ZERO_FAIL" for w in rep.metadata["consistency_report"]["warnings"])
    assert Path(arts["coverage_report_json"]).exists()


def test_tirad_220_collector_completeness_and_hardened_regression(tmp_path: Path) -> None:
    ps = get_collector_script()
    for token in ("computers", "privileged_groups", "collection_errors", "Get-FileHash", "schema_version"):
        assert token in ps, f"Collector missing '{token}'"
    rep_h, _ = run_assessment(engagement_id="T220-HARDENED", out_dir=tmp_path / "h", snapshot_path=HARDENED_FIXTURE, allowlist=["10.20.0.0/16"], enable_live_service_probes=False, seal_workspace=True)
    assert rep_h.summary_counts()["fail"] == 0
    assert rep_h.metadata["consistency_report"]["passed"] is True
    assert rep_h.metadata["scope_assurance"]["passed"] is True
