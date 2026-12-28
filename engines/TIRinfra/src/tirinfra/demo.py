"""Synthetic RFC 1918 demo dataset seeder for offline TIRinfra demonstrations & sample reports.

Clearly synthetic ("Acme Meridian Demo Corp", 10.20.x.x). Zero real targets or credentials.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from tirinfra.core.enums import (
    Criticality,
    DeviceCategory,
    ExecutionProfile,
    ZoneType,
)
from tirinfra.core.models import (
    AssetRecord,
    CIAImpact,
    EngagementRecord,
    ObservedFlow,
    ServiceRecord,
)
from tirinfra.importers.inventory import make_asset_id

DEMO_ENGAGEMENT_ID = "ENG-DEMO-001"


def build_demo_bundle(engagement_id: str = DEMO_ENGAGEMENT_ID) -> tuple[EngagementRecord, list[AssetRecord], list[ObservedFlow], dict[str, Any]]:
    """Return synthetic enterprise campus engagement covering all TIRinfra asset categories."""
    engagement = EngagementRecord(
        engagement_id=engagement_id,
        client_name="Acme Meridian Demo Corp (SYNTHETIC)",
        assessment_name="Q4 Enterprise Campus Infrastructure Assessment (Offline Demo)",
        authorization_ref="ROE-DEMO-2026-001",
        authorized_by="CISO Office (Demo)",
        start_date="2026-12-01",
        end_date="2026-12-31",
        profile=ExecutionProfile.PASSIVE,
        notes="Synthetic RFC 1918 dataset demonstrating M1–M20 capabilities safely offline.",
    )

    def _svc(port: int, name: str, *, proto: str = "tcp", tls: bool = False, tls_ver: str = "", self_signed: bool | None = None, auth_req: bool | None = None, banner: str = "", headers: dict[str, str] | None = None, meta: dict[str, Any] | None = None) -> ServiceRecord:
        return ServiceRecord(
            port=port,
            protocol=proto,
            service_name=name,
            tls_enabled=tls,
            tls_version=tls_ver,
            cert_self_signed=self_signed,
            auth_required=auth_req,
            banner=banner,
            http_headers=headers or {},
            metadata=meta or {},
        )

    assets = [
        AssetRecord(
            asset_id=make_asset_id(engagement_id, "10.20.1.1"),
            engagement_id=engagement_id,
            ip="10.20.1.1",
            mac="00:09:0F:11:22:33",
            hostname="fw-edge-01.demo.local",
            vendor="Fortinet",
            model="FortiGate 100F",
            firmware_version="7.2.5",
            vlan="10",
            zone=ZoneType.MANAGEMENT,
            criticality=Criticality.CRITICAL,
            business_owner="NetSec Team",
            cia_impact=CIAImpact(confidentiality=Criticality.CRITICAL, integrity=Criticality.CRITICAL, availability=Criticality.CRITICAL),
            config_facts={"mgmt_exposed_untrusted": True, "mfa_enabled": False, "syslog_configured": True, "ntp_configured": True},
            services=[
                _svc(443, "https", tls=True, tls_ver="TLSv1.2", self_signed=True),
                _svc(10443, "ssl-vpn", tls=True, tls_ver="TLSv1.1"),
                _svc(22, "ssh", banner="SSH-2.0-OpenSSH_8.x"),
            ],
        ),
        AssetRecord(
            asset_id=make_asset_id(engagement_id, "10.20.1.2"),
            engagement_id=engagement_id,
            ip="10.20.1.2",
            mac="00:1B:D5:44:55:66",
            hostname="core-rtr-01.demo.local",
            vendor="Cisco Systems",
            model="ISR 4331 IOS XE",
            firmware_version="17.6.4",
            vlan="10",
            zone=ZoneType.MANAGEMENT,
            criticality=Criticality.CRITICAL,
            business_owner="Network Engineering",
            config_facts={"mgmt_plane_restricted": False, "syslog_configured": False, "ntp_configured": False},
            services=[
                _svc(23, "telnet", banner="Cisco IOS Telnet"),
                _svc(80, "http", headers={"server": "cisco-IOS"}),
                _svc(161, "snmp", proto="udp", meta={"snmp_v1_v2c_enabled": True, "snmp_version": "2c"}),
                _svc(22, "ssh", banner="SSH-2.0-Cisco-1.25"),
            ],
        ),
        AssetRecord(
            asset_id=make_asset_id(engagement_id, "10.20.1.10"),
            engagement_id=engagement_id,
            ip="10.20.1.10",
            mac="00:14:22:77:88:99",
            hostname="idrac-srv-01.demo.local",
            vendor="Dell (iDRAC/Enterprise)",
            model="iDRAC9",
            firmware_version="6.10.00",
            vlan="10",
            zone=ZoneType.MANAGEMENT,
            criticality=Criticality.CRITICAL,
            business_owner="Server Infra",
            config_facts={"oob_isolated": False},
            services=[
                _svc(623, "ipmi", proto="udp"),
                _svc(443, "https", tls=True, tls_ver="TLSv1.1", self_signed=True),
            ],
        ),
        AssetRecord(
            asset_id=make_asset_id(engagement_id, "10.20.20.15"),
            engagement_id=engagement_id,
            ip="10.20.20.15",
            mac="00:11:0A:AA:BB:CC",
            hostname="prt-fin-01.demo.local",
            vendor="HP",
            model="LaserJet Enterprise M507",
            firmware_version="5.3.0",
            vlan="20",
            zone=ZoneType.PRINTER,
            criticality=Criticality.MEDIUM,
            business_owner="Finance Ops",
            config_facts={"storage_encrypted": False, "smtp_tls_enabled": False, "ldap_tls_enabled": False},
            services=[
                _svc(80, "http", headers={"server": "HP HTTP Server", "www-authenticate": "Basic realm=HP"}),
                _svc(631, "ipp", tls=False),
                _svc(9100, "jetdirect"),
                _svc(515, "lpd"),
                _svc(445, "smb", meta={"smb_signing_required": False}),
            ],
        ),
        AssetRecord(
            asset_id=make_asset_id(engagement_id, "10.20.30.21"),
            engagement_id=engagement_id,
            ip="10.20.30.21",
            mac="44:19:B6:12:34:56",
            hostname="cam-lobby-01.demo.local",
            vendor="Hikvision",
            model="DS-2CD2143G2-I Camera",
            firmware_version="5.5.120",
            vlan="30",
            zone=ZoneType.CCTV,
            criticality=Criticality.HIGH,
            business_owner="Physical Security",
            cia_impact=CIAImpact(confidentiality=Criticality.HIGH, integrity=Criticality.HIGH, availability=Criticality.HIGH, physical_safety=Criticality.HIGH),
            config_facts={"cloud_p2p_enabled": True},
            services=[
                _svc(80, "http", headers={"server": "App-webs"}),
                _svc(554, "rtsp", auth_req=False),
                _svc(8000, "hikvision-sdk"),
            ],
        ),
        AssetRecord(
            asset_id=make_asset_id(engagement_id, "10.20.30.5"),
            engagement_id=engagement_id,
            ip="10.20.30.5",
            mac="3C:EF:8C:65:43:21",
            hostname="nvr-hq-01.demo.local",
            vendor="Dahua Technology",
            model="DH-NVR5216",
            firmware_version="2.800.1",
            vlan="30",
            zone=ZoneType.CCTV,
            criticality=Criticality.HIGH,
            business_owner="Physical Security",
            config_facts={"ntp_configured": False},
            services=[
                _svc(80, "http", headers={"server": "Dahua"}),
                _svc(37777, "dahua-dvr"),
                _svc(554, "rtsp"),
            ],
        ),
        AssetRecord(
            asset_id=make_asset_id(engagement_id, "10.20.40.12"),
            engagement_id=engagement_id,
            ip="10.20.40.12",
            mac="00:17:61:AA:11:22",
            hostname="bio-gate-01.demo.local",
            vendor="ZKTeco",
            model="inBio 460 Biometric",
            firmware_version="2.4.1",
            vlan="40",
            zone=ZoneType.BIOMETRIC,
            criticality=Criticality.CRITICAL,
            business_owner="HR & Facilities",
            cia_impact=CIAImpact(confidentiality=Criticality.CRITICAL, integrity=Criticality.CRITICAL, availability=Criticality.HIGH, physical_safety=Criticality.CRITICAL),
            config_facts={"comm_key_enabled": False, "employee_db_exposed": True, "ntp_configured": False},
            services=[
                _svc(4370, "zkteco"),
                _svc(23, "telnet"),
                _svc(80, "http", meta={"default_config_indicator": "Factory welcome banner indicator"}),
            ],
        ),
        AssetRecord(
            asset_id=make_asset_id(engagement_id, "10.20.50.30"),
            engagement_id=engagement_id,
            ip="10.20.50.30",
            mac="00:0C:29:AB:CD:EF",
            hostname="esxi-01.demo.local",
            vendor="VMware",
            model="ESXi Hypervisor",
            firmware_version="7.0.3",
            vlan="50",
            zone=ZoneType.SERVER,
            criticality=Criticality.CRITICAL,
            business_owner="Cloud & Virtualization",
            config_facts={"syslog_configured": False, "ntp_configured": True},
            services=[
                _svc(443, "https", tls=True, tls_ver="TLSv1.2", self_signed=True),
                _svc(902, "vmware-authd"),
            ],
        ),
        AssetRecord(
            asset_id=make_asset_id(engagement_id, "10.20.50.40"),
            engagement_id=engagement_id,
            ip="10.20.50.40",
            mac="00:11:32:DE:AD:01",
            hostname="nas-backup-01.demo.local",
            vendor="Synology",
            model="RackStation RS1221+",
            firmware_version="7.1",
            vlan="50",
            zone=ZoneType.SERVER,
            criticality=Criticality.HIGH,
            business_owner="Backup Admin",
            config_facts={"mfa_enabled": False, "syslog_configured": False},
            services=[
                _svc(5000, "http-alt", tls=False),
                _svc(2049, "nfs"),
                _svc(445, "smb", meta={"smbv1_enabled": True}),
            ],
        ),
        AssetRecord(
            asset_id=make_asset_id(engagement_id, "10.20.60.11"),
            engagement_id=engagement_id,
            ip="10.20.60.11",
            mac="B8:27:EB:01:02:03",
            hostname="tv-boardroom-01.demo.local",
            vendor="Raspberry Pi / IoT",
            model="Smart Display",
            vlan="60",
            zone=ZoneType.IOT,
            criticality=Criticality.LOW,
            business_owner="Workplace IT",
            registered_in_baseline=False,
            config_facts={"egress_restricted": False},
            services=[_svc(80, "http")],
        ),
        AssetRecord(
            asset_id=make_asset_id(engagement_id, "10.20.70.50"),
            engagement_id=engagement_id,
            ip="10.20.70.50",
            mac="00:18:AE:99:00:11",
            hostname="bms-chiller-plc-01.demo.local",
            vendor="Siemens (OT/BMS)",
            model="S7-1200 BMS Controller",
            vlan="70",
            zone=ZoneType.OT,
            criticality=Criticality.CRITICAL,
            business_owner="Facilities Engineering",
            config_facts={"ot_segmented": False},
            services=[_svc(102, "s7comm"), _svc(502, "modbus")],
        ),
        AssetRecord(
            asset_id=make_asset_id(engagement_id, "10.20.80.100"),
            engagement_id=engagement_id,
            ip="10.20.80.100",
            mac="78:8A:20:00:00:99",
            hostname="guest-client-100",
            vlan="80",
            zone=ZoneType.GUEST,
            criticality=Criticality.LOW,
            device_category=DeviceCategory.WORKSTATION,
            manual_category_override=True,
            classification_confidence=1.0,
            registered_in_baseline=False,
        ),
        AssetRecord(
            asset_id=make_asset_id(engagement_id, "10.20.100.42"),
            engagement_id=engagement_id,
            ip="10.20.100.42",
            mac="",
            hostname="corp-laptop-42",
            vlan="100",
            zone=ZoneType.USER_CORP,
            criticality=Criticality.LOW,
            device_category=DeviceCategory.WORKSTATION,
            manual_category_override=True,
            classification_confidence=1.0,
        ),
    ]

    flows = [
        ObservedFlow(src_ip="10.20.80.100", src_vlan="80", src_zone=ZoneType.GUEST, dst_ip="10.20.20.15", dst_port=9100, dst_vlan="20", dst_zone=ZoneType.PRINTER, packet_count=48, source="demo_fw_log.csv"),
        ObservedFlow(src_ip="10.20.80.100", src_vlan="80", src_zone=ZoneType.GUEST, dst_ip="10.20.1.2", dst_port=23, dst_vlan="10", dst_zone=ZoneType.MANAGEMENT, packet_count=12, source="demo_fw_log.csv"),
        ObservedFlow(src_ip="10.20.100.42", src_vlan="100", src_zone=ZoneType.USER_CORP, dst_ip="10.20.30.21", dst_port=554, dst_vlan="30", dst_zone=ZoneType.CCTV, packet_count=320, source="demo_fw_log.csv"),
        ObservedFlow(src_ip="10.20.100.42", src_vlan="100", src_zone=ZoneType.USER_CORP, dst_ip="10.20.40.12", dst_port=4370, dst_vlan="40", dst_zone=ZoneType.BIOMETRIC, packet_count=94, source="demo_fw_log.csv"),
        ObservedFlow(src_ip="10.20.100.42", src_vlan="100", src_zone=ZoneType.USER_CORP, dst_ip="10.20.70.50", dst_port=502, dst_vlan="70", dst_zone=ZoneType.OT, packet_count=17, source="demo_fw_log.csv"),
        ObservedFlow(src_ip="10.20.60.11", src_vlan="60", src_zone=ZoneType.IOT, dst_ip="10.20.50.40", dst_port=445, dst_vlan="50", dst_zone=ZoneType.SERVER, packet_count=65, source="demo_fw_log.csv"),
    ]

    sample_scope = {
        "engagement_id": engagement_id,
        "client_name": engagement.client_name,
        "assessment_name": engagement.assessment_name,
        "profile": "passive",
        "authorization": {
            "approved": True,
            "ticket_id": "ROE-DEMO-2026-001",
            "approved_by": "CISO Office (Demo)",
            "valid_from": "2026-01-01T00:00:00Z",
            "valid_until": "2027-12-31T23:59:59Z",
            "maintenance_window": False,
        },
        "allowed_cidrs": ["10.20.0.0/16"],
        "exclusions": ["10.20.70.50/32"],
        "vlans": {
            "10": {"cidr": "10.20.1.0/24", "zone": "management"},
            "20": {"cidr": "10.20.20.0/24", "zone": "printer"},
            "30": {"cidr": "10.20.30.0/24", "zone": "cctv"},
            "40": {"cidr": "10.20.40.0/24", "zone": "biometric"},
            "50": {"cidr": "10.20.50.0/24", "zone": "server"},
            "60": {"cidr": "10.20.60.0/24", "zone": "iot"},
            "70": {"cidr": "10.20.70.0/24", "zone": "ot"},
            "80": {"cidr": "10.20.80.0/24", "zone": "guest"},
            "100": {"cidr": "10.20.100.0/24", "zone": "user_corp"},
        },
    }
    return engagement, assets, flows, sample_scope


def write_sample_inputs(target_dir: Path) -> dict[str, Path]:
    """Write ready-to-use demo scope, inventory, flows, and Cisco config export files."""
    import yaml

    target_dir.mkdir(parents=True, exist_ok=True)
    _, assets, flows, scope_dict = build_demo_bundle()

    scope_path = target_dir / "scope.yaml"
    scope_path.write_text(yaml.safe_dump(scope_dict, sort_keys=False), encoding="utf-8")

    inv_path = target_dir / "inventory.json"
    inv_path.write_text(
        json.dumps({"assets": [a.model_dump(mode="json") for a in assets]}, indent=2),
        encoding="utf-8",
    )

    flows_path = target_dir / "flows.json"
    flows_path.write_text(
        json.dumps({"flows": [f.model_dump(mode="json") for f in flows]}, indent=2),
        encoding="utf-8",
    )

    cisco_cfg = target_dir / "core-rtr-01.cfg"
    cisco_cfg.write_text(
        """hostname core-rtr-01
no service password-encryption
ip http server
snmp-server community DEMO_PLACEHOLDER_STR RW
line vty 0 4
 transport input telnet ssh
router ospf 1
 network 10.20.0.0 0.0.255.255 area 0
""",
        encoding="utf-8",
    )
    return {"scope": scope_path, "inventory": inv_path, "flows": flows_path, "cisco_config": cisco_cfg}
