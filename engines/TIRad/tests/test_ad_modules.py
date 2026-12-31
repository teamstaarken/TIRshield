from __future__ import annotations

import json
import socket
from pathlib import Path

import pytest

from tirad.core.catalog import validate_finding_dod
from tirad.core.evidence import EvidenceRepository
from tirad.core.scope import ScopeEngine
from tirad.core.vault import verify_no_unredacted_secrets
from tirad.modules.ad.acl import audit_ad_acls
from tirad.modules.ad.adcs import audit_adcs_advanced
from tirad.modules.ad.auth_baseline import build_auth_security_baseline
from tirad.modules.ad.collector import get_collector_script
from tirad.modules.ad.drift import analyze_privilege_drift
from tirad.modules.ad.gpo import audit_gpo_and_sysvol, audit_gpo_deep
from tirad.modules.ad.hybrid import audit_hybrid_deep
from tirad.modules.ad.laps import audit_windows_laps
from tirad.modules.ad.ldap import probe_ldap_dc_live
from tirad.modules.ad.lifecycle import audit_object_lifecycle_configurable
from tirad.modules.ad.runner import run_ad_assessment
from tirad.modules.ad.trusts import audit_ad_trusts

FIXTURE_PATH = Path(__file__).resolve().parent.parent / "examples" / "sample_lab_snapshot.json"


def test_ad_lab_snapshot_and_ldap_fail_closed(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    def _forbid(*args, **kwargs):
        raise AssertionError(f"Unexpected socket opened: {args}")

    monkeypatch.setattr(socket, "create_connection", _forbid)
    assert probe_ldap_dc_live("10.10.1.10", scope=None)["blocked_by_scope"] is True
    scope = ScopeEngine.from_lists(allowlist=["10.10.0.0/16"], denylist=["10.10.99.0/24"])
    ad_blk, ad_blk_f = run_ad_assessment(dc_host="10.10.99.5", scope=scope)
    assert ad_blk["blocked_by_scope"] is True and any(f.finding_id == "TIRAD-SCOPE-001" for f in ad_blk_f)

    snap = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    ad_sum, ad_findings = run_ad_assessment(ad_data=snap, scope=scope)
    ids = {f.finding_id for f in ad_findings}
    expected = {
        "TIRAD-LDAP-001", "TIRAD-LDAP-002", "TIRAD-LDAP-003",
        "TIRAD-KRB-001", "TIRAD-KRB-002", "TIRAD-KRB-003",
        "TIRAD-POSTURE-001", "TIRAD-POSTURE-002", "TIRAD-POSTURE-003",
        "TIRAD-POSTURE-004", "TIRAD-POSTURE-005", "TIRAD-POSTURE-006",
        "TIRAD-POSTURE-008", "TIRAD-POSTURE-009", "TIRAD-POSTURE-011",
        "TIRAD-POSTURE-012", "TIRAD-POSTURE-013",
        "TIRAD-ACL-DCSYNC", "TIRAD-ACL-SHADOW", "TIRAD-ACL-RBCD",
        "TIRAD-ACL-001", "TIRAD-ACL-002",
        "TIRAD-ADCS-001", "TIRAD-ADCS-003", "TIRAD-ADCS-005", "TIRAD-ADCS-006",
        "TIRAD-GPO-001", "TIRAD-GPO-002",
        "TIRAD-ENTRA-001", "TIRAD-LIFE-001",
    }
    assert expected.issubset(ids), f"Missing AD IDs: {expected - ids}"
    assert ad_sum["acl_graph"]["dcsync_acl_count"] == 1
    assert ad_sum["acl_graph"]["shadow_acl_count"] == 1
    assert ad_sum["acl_graph"]["rbcd_count"] == 1
    repo = EvidenceRepository(tmp_path / "ev")
    repo.ingest_findings(ad_findings, engagement_id="AD-TEST")
    assert repo.verify_integrity()[0] is True
    for f in ad_findings:
        assert validate_finding_dod(f)[0] is True
    assert verify_no_unredacted_secrets([f.to_dict() for f in ad_findings])[0] is True


def test_acl_gmsa_scriptpath_delegation_and_pki_flag_metadata_only() -> None:
    ad = {
        "domain": "corp.local",
        "users": [{
            "sam_account_name": "gmsa_app$", "is_gmsa": True,
            "principals_allowed_to_retrieve_managed_password": ["Domain Users"],
        }],
        "acls": [
            {"principal": "CORP\\helpdesk", "target_object": "CN=ceo,DC=corp,DC=local", "right": "WriteProperty", "attribute": "scriptPath", "access_type": "Allow"},
            {"principal": "CORP\\helpdesk", "target_object": "CN=app01,DC=corp,DC=local", "right": "WriteProperty", "attribute": "msDS-AllowedToDelegateTo", "access_type": "Allow"},
        ],
    }
    graph, findings = audit_ad_acls(ad)
    fids = {f.finding_id for f in findings}
    assert {"TIRAD-ACL-GMSA", "TIRAD-ACL-SCRIPT", "TIRAD-ACL-DELEG"}.issubset(fids)
    assert graph["gmsa_acl_count"] == 1 and graph["script_acl_count"] == 1 and graph["deleg_pki_acl_count"] == 1
    gmsa_f = next(f for f in findings if f.finding_id == "TIRAD-ACL-GMSA")
    assert gmsa_f.evidence["secret_values_read"] is False


def test_gpo_sysvol_xml_cpassword_hardening_and_adcs_advanced(tmp_path: Path) -> None:
    xml_dir = tmp_path / "SYSVOL" / "Groups"
    xml_dir.mkdir(parents=True)
    secret_stub = "FAKE_DUMMY_CPASSWORD_VALUE_NEVER_LOG_123"
    (xml_dir / "Groups.xml").write_text(f'<Groups><Group name="BUILTIN\\Administrators"><Properties cpassword="{secret_stub}" userName="localadmin" /></Group></Groups>', encoding="utf-8")

    sysvol_f = audit_gpo_and_sysvol({"domain": "lab.local"}, sysvol_dir=tmp_path / "SYSVOL")
    fids_s = {f.finding_id for f in sysvol_f}
    assert {"TIRAD-GPO-002", "TIRAD-GPO-XML"}.issubset(fids_s)
    serialized = json.dumps([f.to_dict() for f in sysvol_f])
    assert secret_stub not in serialized and "REDACTED_NOT_EXTRACTED" in serialized

    ad = {
        "domain": "corp.local",
        "group_memberships": {"Helpdesk": ["bob"]},
        "gpos": [
            {
                "name": "DC-Baseline", "linked_to_tier0": True, "block_inheritance_on_tier0": True,
                "acls": [{"principal": "Helpdesk", "right": "GenericAll"}],
                "scripts": [{"path": "\\\\corp.local\\SYSVOL\\logon.ps1", "type": "logon", "writable_by": ["Domain Users"]}],
                "security_settings": {
                    "min_password_length": 8, "firewall_domain_enabled": False,
                    "smb_signing_required": False, "always_install_elevated": True,
                    "wdigest_use_logon_credential": True,
                },
            },
            {
                "name": "Orphan-Policy", "linked_ous": [],
                "security_settings": {"smb_signing_required": True},
            },
        ],
        "adcs": {
            "certificate_templates": [{
                "name": "Corp-Auth-V1", "ekus": ["1.3.6.1.5.5.7.3.2"],
                "enrollment_principals": ["Domain Users"], "validity_days": 730,
                "issuance_policy_linked_priv_group": "Domain Admins",
                "weak_explicit_mapping_allowed": True,
                "enrollee_supplies_subject": True, "auto_enroll_enabled": True,
            }],
            "certificate_authorities": [{"name": "CA01", "tier0_isolated": False, "backup_operator_restricted": False, "key_length": 1024}],
        },
    }
    edges, gpo_f, gpo_s = audit_gpo_deep(ad)
    assert len(edges) >= 2 and gpo_s["indirect_paths_count"] == 1 and gpo_s["conflicts_count"] == 1
    assert gpo_s["unlinked_gpos_count"] == 1 and gpo_s["hardening_issues_count"] == 2
    assert {"TIRAD-GPO-DEEP-001", "TIRAD-GPO-DEEP-003", "TIRAD-GPO-DEEP-004", "TIRAD-GPO-HARDEN", "TIRAD-GPO-DEEP-005"}.issubset({f.finding_id for f in gpo_f})

    prev_adcs = {"certificate_templates": [{"name": "Corp-Auth-V1", "enrollee_supplies_subject": False, "validity_days": 365}]}
    adcs_f, adcs_s = audit_adcs_advanced(ad, previous_adcs=prev_adcs)
    assert {"TIRAD-ADCS-ADV-001", "TIRAD-ADCS-ADV-002", "TIRAD-ADCS-ADV-003", "TIRAD-ADCS-DRIFT-001"} == {f.finding_id for f in adcs_f}
    assert adcs_s["template_changes_count"] == 1
    empty_f, empty_s = audit_adcs_advanced({"domain": "no-pki.local"})
    assert empty_f == [] and empty_s["applicable"] is False


def test_laps_trusts_drift_lifecycle_hybrid_auth_and_collector() -> None:
    laps_f, laps_s = audit_windows_laps({
        "domain": "corp.local",
        "laps": {
            "mode": "legacy_laps", "windows_laps_deployed": False, "legacy_laps_deployed": True,
            "encryption_enabled": False, "backup_directory_configured": False, "dsrm_or_privileged_coverage": False,
            "read_acl_principals": [{"principal": "CORP\\Helpdesk", "ou": "OU=Tier0,DC=corp,DC=local"}],
        },
        "computers": [{"name": "SRV01$", "is_dc": False, "laps_enabled": False}, {"name": "WS01$", "is_dc": False, "laps_mode": "legacy"}],
    })
    assert laps_s["passwords_retrieved"] is False
    assert {"TIRAD-LAPS-002", "TIRAD-LAPS-003", "TIRAD-LAPS-004", "TIRAD-LAPS-005"}.issubset({f.finding_id for f in laps_f})

    edges, tr_f = audit_ad_trusts({
        "domain": "corp.local",
        "trusts": [{"partner": "ext.local", "direction": "bidirectional", "sid_filtering_enabled": False, "selective_auth": False, "encryption_types": "rc4", "tgt_delegation_enabled": True}],
    })
    assert len(edges) == 2 and {f.finding_id for f in tr_f} == {"TIRAD-TRUST-001", "TIRAD-TRUST-002", "TIRAD-TRUST-003"}

    base = {"domain": "corp.local", "privileged_groups": {"Domain Admins": ["admin1"]}}
    curr = {
        "domain": "corp.local",
        "privileged_groups": {"Domain Admins": ["admin1", "new_admin", "OpsNested"]},
        "group_memberships": {"OpsNested": ["bob"]},
        "users": [
            {"sam_account_name": "bob", "role_changed": True, "admin_count": 1, "inactive_days": 45},
            {"sam_account_name": "svc_dup1", "service_principal_names": ["HTTP/app.corp.local"], "inactive_days": 200, "owner": ""},
            {"sam_account_name": "svc_dup2", "service_principal_names": ["HTTP/app.corp.local"], "enabled": False, "admin_count": 1},
        ],
        "computers": [{"name": "OLD01$", "inactive_days": 70, "orphaned": True}],
        "auth_policy_silos": [],
        "entra_hybrid": {"tenant": "corp.onmicrosoft.com", "sync_account_excessive_privs": True, "onprem_cloud_admin_overlap": True, "federation_signing_cert_expiring_days": 10},
    }
    drift_rep, drift_f = analyze_privilege_drift(curr, baseline_ad=base)
    assert "new_admin" in drift_rep["newly_privileged"]
    assert {"TIRAD-DRIFT-001", "TIRAD-DRIFT-002"} == {f.finding_id for f in drift_f}

    life_f, life_s = audit_object_lifecycle_configurable(curr, user_inactive_days=30, computer_stale_days=60, service_unused_days=120)
    assert life_s["duplicate_spn_count"] == 1 and life_s["disabled_privileged_count"] == 1
    assert {"TIRAD-LIFE-002", "TIRAD-LIFE-003"} == {f.finding_id for f in life_f}

    hyb_f, hyb_s = audit_hybrid_deep(curr)
    assert hyb_s["issues_count"] == 3 and hyb_f[0].finding_id == "TIRAD-ENTRA-002"

    dash, auth_f = build_auth_security_baseline(curr)
    assert dash["controls"]["auth_policy_silos_configured"] is False and auth_f[0].finding_id == "TIRAD-AUTH-001"

    ps = get_collector_script()
    assert "trustedDomain" in ps and "groupPolicyContainer" in ps and "pKIEnrollmentService" in ps
    assert "passwords_collected" in ps and "secretsdump" not in ps.lower()
