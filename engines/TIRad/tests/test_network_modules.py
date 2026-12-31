from __future__ import annotations

import json
import socket
from pathlib import Path

import pytest

from tirad.core.scope import ScopeEngine
from tirad.modules.network.assets import build_asset_relationship_model
from tirad.modules.network.discovery import classify_asset, discover_host
from tirad.modules.network.dns import audit_dns_security
from tirad.modules.network.endpoints import audit_endpoint_posture
from tirad.modules.network.ipv6 import audit_ipv6_posture
from tirad.modules.network.protocols import audit_protocol_intelligence
from tirad.modules.network.runner import run_network_assessment
from tirad.modules.network.segmentation import validate_segmentation_policies
from tirad.modules.network.services import (
    probe_dns_recursion_live,
    probe_mssql_prelogin_live,
    probe_rdp_nla_live,
    probe_winrm_live,
)
from tirad.modules.network.smb import probe_smb_host_live
from tirad.modules.network.snmp import audit_snmp_records, probe_snmp_port_live
from tirad.modules.network.tls import probe_tls_endpoint_live

FIXTURE_PATH = Path(__file__).resolve().parent.parent / "examples" / "sample_lab_snapshot.json"


def test_all_network_probes_fail_closed_and_block_excluded_hosts(monkeypatch: pytest.MonkeyPatch) -> None:
    def _forbid(*args, **kwargs):
        raise AssertionError(f"Socket opened against blocked/unscoped host: {args}")

    monkeypatch.setattr(socket, "create_connection", _forbid)
    assert discover_host("10.10.1.10", scope=None)["blocked_by_scope"] is True
    assert probe_smb_host_live("10.10.1.10", scope=None)["blocked_by_scope"] is True
    assert probe_tls_endpoint_live("10.10.1.10", 443, scope=None)["blocked_by_scope"] is True
    assert probe_rdp_nla_live("10.10.1.10", scope=None)["blocked_by_scope"] is True
    assert probe_mssql_prelogin_live("10.10.1.10", scope=None)["blocked_by_scope"] is True
    assert probe_winrm_live("10.10.1.10", scope=None)["blocked_by_scope"] is True
    assert probe_dns_recursion_live("10.10.1.10", scope=None)["blocked_by_scope"] is True
    assert probe_snmp_port_live("10.10.1.10", scope=None)["blocked_by_scope"] is True

    snap = {
        "assets": [
            {"ip": "10.10.99.5", "hostname": "excluded.lab.local", "open_ports": [445, 636, 3389, 1433, 5985]},
            {"ip": "10.10.1.20", "hostname": "dc-prod.lab.local", "open_ports": [445]},
        ]
    }
    scope = ScopeEngine.from_lists(allowlist=["10.10.0.0/16"], denylist=["10.10.99.5", "dc-prod.lab.local"])
    net_sum, net_fnds = run_network_assessment(snapshot_data=snap, scope=scope, enable_live_service_probes=True)
    assert net_sum["hosts_blocked_by_scope"] == 2
    assert any(f.finding_id == "TIRNET-SCOPE-001" for f in net_fnds)


def test_network_lab_snapshot_zone_classification_and_local_ca_regression() -> None:
    assert classify_asset([445], "fin-app01.corp.local")[3] == "finance"
    assert classify_asset([445], "erp-app01.corp.local")[3] == "erp"
    assert classify_asset([445], "ca01.corp.local")[3] == "tier0"
    assert classify_asset([445], "sap-erp01.corp.local")[3] == "erp"
    assert classify_asset([5432], "pg01.corp.local")[3] == "database"
    assert classify_asset([445], "veeam-bkp01.corp.local")[3] == "backup"
    assert classify_asset([443], "vcenter01.corp.local")[3] == "virtualization"

    snap = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    scope = ScopeEngine.from_lists(allowlist=["10.10.0.0/16"], denylist=["10.10.99.0/24"])
    net_sum, net_findings = run_network_assessment(snapshot_data=snap, scope=scope)
    ids = {f.finding_id for f in net_findings}
    expected = {
        "TIRNET-DISC-001", "TIRNET-SMB-001", "TIRNET-SMB-002", "TIRNET-SMB-003",
        "TIRNET-SMB-005", "TIRNET-TLS-001", "TIRNET-NTLM-001", "TIRNET-NTLM-002",
        "TIRNET-SVC-001", "TIRNET-SVC-002", "TIRNET-SVC-003",
        "TIRNET-SEG-001", "TIRNET-DNS-001",
    }
    assert expected.issubset(ids), f"Missing NET IDs: {expected - ids}"
    assert len(net_sum["segmentation_edges"]) == 2


def test_dns_snmp_protocols_ipv6_endpoints_segmentation_and_asset_graph() -> None:
    dns_f = audit_dns_security({
        "domain": "corp.local", "axfr_allowed": True, "adidns_insecure_updates": True,
        "records": [{"name": "old.corp.local", "type": "CNAME", "target": "gone.corp.local", "age_days": 365, "dangling": True}],
    })
    assert {f.finding_id for f in dns_f} == {"TIRNET-DNS-AXFR", "TIRNET-DNS-DYN", "TIRNET-DNS-STALE"}

    snmp_f = audit_snmp_records([{
        "hostname": "sw01.corp.local", "versions_enabled": ["v2c"],
        "community_string": "public", "read_write_enabled": True,
        "v3_security_level": "authNoPriv", "v3_auth_protocol": "md5", "v3_priv_protocol": "des",
    }])
    assert {f.finding_id for f in snmp_f} == {"TIRNET-SNMP-001", "TIRNET-SNMP-002", "TIRNET-SNMP-003", "TIRNET-SNMP-004"}
    assert "public" not in json.dumps([f.evidence for f in snmp_f]).lower()

    ep_f, ep_s = audit_endpoint_posture([{
        "hostname": "ws01.corp.local", "credential_guard_enabled": False, "lsa_ppl_enabled": False,
        "defender_enabled": False, "firewall_domain_enabled": False, "powershell_v2_enabled": True,
        "rdp_nla_required": False, "local_admins": ["Domain Users", "a", "b", "c", "d"],
        "missing_security_updates": 4, "os_eol": True, "smb_signing_required": False,
    }])
    assert ep_s["endpoints_audited"] == 1
    assert {"TIRNET-EP-001", "TIRNET-EP-002", "TIRNET-EP-003", "TIRNET-EP-004", "TIRNET-EP-005"} == {f.finding_id for f in ep_f}

    proto_f, _ = audit_protocol_intelligence([
        {"protocol": "ssh", "hostname": "lnx01", "port": 22, "ssh_v1_enabled": True, "permit_root_login": True},
        {"protocol": "rpc", "hostname": "dc01", "port": 135, "unrestricted_epmap": True},
        {"protocol": "http_admin", "hostname": "vcenter01", "port": 80, "cleartext_http": True, "mfa_enforced": False},
        {"protocol": "nfs", "hostname": "nas01", "port": 2049, "exports": [{"path": "/data", "world_accessible": True, "no_root_squash": True}]},
    ])
    assert {"TIRNET-PROTO-SSH", "TIRNET-PROTO-RPC", "TIRNET-PROTO-ADMIN", "TIRNET-PROTO-NFS"} == {f.finding_id for f in proto_f}

    v6_f, _ = audit_ipv6_posture({"ipv6_enabled": True, "ra_guard_enabled": False, "dhcpv6_guard_enabled": False, "ipv6_firewall_parity": False})
    assert v6_f[0].finding_id == "TIRNET-IPV6-001"

    seg_edges, seg_f, seg_rep = validate_segmentation_policies({
        "vlans": [{"vlan_id": 10, "cidr": "10.10.1.0/24", "zone": "corp_user"}, {"vlan_id": 90, "cidr": "10.10.90.0/24", "zone": "finance"}],
        "approved_policies": [{"source_zone": "corp_user", "target_zone": "finance", "ports": [443], "approved": True}],
        "flows": [
            {"source_ip": "10.10.1.10", "target_ip": "10.10.90.5", "port": 443, "allowed": True, "note": "ERP web UI"},
            {"source_ip": "10.10.1.10", "target_ip": "10.10.90.5", "port": 3389, "allowed": True, "note": "Unapproved RDP"},
        ],
    })
    assert seg_rep["approved_flows_count"] == 1 and seg_rep["violations_count"] == 1 and seg_rep["admin_vlan_exposures_count"] == 1
    assert seg_edges and seg_f[0].finding_id == "TIRNET-SEG-POL-001"

    model = build_asset_relationship_model(
        assets=[{"ip": "10.10.90.5", "hostname": "fin01.corp.local", "open_ports": [443, 3389], "zone": "finance"}],
        ad_data={"domain": "corp.local", "computers": [{"name": "FIN01$", "is_dc": False}]},
        vlans=[{"vlan_id": 90, "cidr": "10.10.90.0/24", "zone": "finance"}],
    )
    assert model["ad_objects_correlated"] == 1 and model["entities"][0]["vlan_id"] == 90
