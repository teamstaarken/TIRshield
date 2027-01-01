"""M59 — Expanded Vendor-Specific Remediation, Rollback & Verification Library.

ADVISORY ONLY: TIRfirewall v1.0.0 NEVER executes or auto-applies changes on
firewalls. Every snippet requires peer review, staging validation, and formal
client change control.
"""

from __future__ import annotations

from tirfirewall.core.finding import Finding

_DISCLAIMER = "ADVISORY ONLY — Validate in staging and obtain formal change approval before executing."

# (vendor_key, check_id) -> (apply_template, rollback_template, verify_template)
_LIBRARY: dict[tuple[str, str], tuple[str, str, str]] = {
    # --- Fortinet FortiGate ---
    ("fortinet", "RB-001"): (
        "config firewall policy\n  edit {rid}\n    set status disable  # Replace with least-privilege rule first\n  next\nend",
        "config firewall policy\n  edit {rid}\n    set status enable\n  next\nend",
        "show firewall policy {rid}",
    ),
    ("fortinet", "RB-002"): (
        "config firewall policy\n  edit {rid}\n    set status disable  # Restrict mgmt access to OOB VPN/jump host\n  next\nend",
        "config firewall policy\n  edit {rid}\n    set status enable\n  next\nend",
        "show firewall policy {rid}",
    ),
    ("fortinet", "RB-012"): (
        "config firewall policy\n  edit {rid}\n    set logtraffic all\n  next\nend",
        "config firewall policy\n  edit {rid}\n    set logtraffic disable\n  next\nend",
        "get firewall policy {rid} | grep logtraffic",
    ),
    ("fortinet", "RB-021"): (
        "config firewall policy\n  edit 0\n    set name \"Explicit-Deny-All-Log\"\n    set srcintf \"any\"\n    set dstintf \"any\"\n    set srcaddr \"all\"\n    set dstaddr \"all\"\n    set action deny\n    set service \"ALL\"\n    set logtraffic all\n  next\nend",
        "# Delete newly added cleanup rule ID after reviewing implicit-deny impact",
        "show firewall policy | grep -A 8 Explicit-Deny-All-Log",
    ),
    ("fortinet", "ADM-001"): (
        "config system interface\n  edit {target}\n    set allowaccess ping  # Remove https/http/ssh/telnet/snmp/fgfm\n  next\nend",
        "config system interface\n  edit {target}\n    set allowaccess ping https ssh\n  next\nend",
        "show system interface {target}",
    ),
    ("fortinet", "ADM-002"): (
        "config system global\n  set admin-https-ssl-versions tlsv1-2 tlsv1-3\n  set admin-ssh-v1 disable\nend",
        "config system global\n  set admin-https-ssl-versions tlsv1-1 tlsv1-2\nend",
        "show full-configuration system global | grep -E 'admin-https-ssl|ssh-v1'",
    ),
    ("fortinet", "ADM-005"): (
        "config system admin\n  edit {target}\n    set two-factor fortitoken  # or email / SAML SSO MFA\n  next\nend",
        "config system admin\n  edit {target}\n    set two-factor disable\n  next\nend",
        "show system admin {target}",
    ),
    ("fortinet", "ADM-006"): (
        "config system admin\n  edit {target}\n    set trusthost1 <JUMP_HOST_IP> 255.255.255.255\n  next\nend",
        "config system admin\n  edit {target}\n    unset trusthost1\n  next\nend",
        "show system admin {target}",
    ),
    ("fortinet", "ADM-009"): (
        "config system password-policy\n  set status enable\n  set minimum-length 14\n  set min-upper-case-letter 1\n  set min-lower-case-letter 1\n  set min-number 1\n  set min-non-alphanumeric 1\nend",
        "config system password-policy\n  set status disable\nend",
        "show system password-policy",
    ),
    ("fortinet", "ADM-010"): (
        "config system global\n  set admin-lockout-threshold 3\n  set admin-lockout-duration 900\nend",
        "config system global\n  set admin-lockout-threshold 0\nend",
        "get system global | grep admin-lockout",
    ),
    ("fortinet", "VPN-001"): (
        "config vpn ipsec phase1-interface\n  edit {target}\n    set ike-version 2\n  next\nend",
        "config vpn ipsec phase1-interface\n  edit {target}\n    set ike-version 1\n  next\nend",
        "show vpn ipsec phase1-interface {target}",
    ),
    ("fortinet", "VPN-003"): (
        "config vpn ipsec phase1-interface\n  edit {target}\n    set proposal aes256gcm-prfsha384\n    set dhgrp 20 19\n  next\nend",
        "# Restore peer-compatible phase1 proposal from encrypted backup",
        "diagnose vpn ike gateway list name {target}",
    ),
    ("fortinet", "VPN-005"): (
        "config vpn ipsec phase2-interface\n  edit {target}\n    set pfs enable\n    set dhgrp 20\n    set proposal aes256gcm\n  next\nend",
        "# Restore peer-compatible phase2 proposal from encrypted backup",
        "show vpn ipsec phase2-interface {target}",
    ),
    ("fortinet", "VPN-017"): (
        "# Stage FortiOS PQC-ready hybrid key exchange (ML-KEM / add-ke1) once supported on BOTH peers\nconfig vpn ipsec phase1-interface\n  edit {target}\n    set ike-version 2\n    set dhgrp 20\n  next\nend",
        "# Revert to approved IKEv2 AEAD proposal",
        "get vpn ipsec phase1-interface {target}",
    ),
    ("fortinet", "LOG-001"): (
        "config log syslogd setting\n  set status enable\n  set server \"<SIEM_IP>\"\n  set mode reliable\n  set enc-algorithm high\n  set port 6514\nend",
        "config log syslogd setting\n  set mode udp\n  set port 514\nend",
        "show log syslogd setting",
    ),
    ("fortinet", "LOG-006"): (
        "config system ntp\n  set ntpsync enable\n  config ntpserver\n    edit 1\n      set server \"<CORP_NTP_IP>\"\n    next\n  end\nend",
        "# Restore previous NTP configuration",
        "diagnose sys ntp status",
    ),
    ("fortinet", "HA-002"): (
        "config system ha\n  set encryption enable\nend",
        "config system ha\n  set encryption disable\nend",
        "get system ha status",
    ),
    ("fortinet", "HA-004"): (
        "config system ha\n  set monitor \"port1\" \"port2\"\nend",
        "config system ha\n  unset monitor\nend",
        "show system ha",
    ),
    ("fortinet", "DEF-FGT-001"): (
        "config system admin\n  edit <ADMIN_USER>\n    set trusthost1 <JUMP_HOST_IP> 255.255.255.255\n  next\nend",
        "config system admin\n  edit <ADMIN_USER>\n    unset trusthost1\n  next\nend",
        "show system admin",
    ),
    ("fortinet", "DEF-FGT-003"): (
        "config system global\n  set pre-login-banner enable\nend",
        "config system global\n  set pre-login-banner disable\nend",
        "get system global | grep pre-login-banner",
    ),
    ("fortinet", "DEF-FGT-004"): (
        "config system ha\n  set encryption enable\nend",
        "config system ha\n  set encryption disable\nend",
        "show system ha | grep encryption",
    ),
    # --- Palo Alto PAN-OS ---
    ("palo alto", "RB-001"): (
        "set rulebase security rules \"{rid}\" disabled yes\n# Replace with least-privilege App-ID rule & commit",
        "set rulebase security rules \"{rid}\" disabled no\n# Commit",
        "show rulebase security rules \"{rid}\"",
    ),
    ("palo alto", "RB-002"): (
        "set rulebase security rules \"{rid}\" disabled yes\n# Move mgmt access to dedicated OOB zone",
        "set rulebase security rules \"{rid}\" disabled no",
        "show rulebase security rules \"{rid}\"",
    ),
    ("palo alto", "RB-012"): (
        "set rulebase security rules \"{rid}\" log-end yes log-setting \"<SIEM_LOG_PROFILE>\"",
        "set rulebase security rules \"{rid}\" log-end no",
        "show rulebase security rules \"{rid}\" log-end",
    ),
    ("palo alto", "RB-016"): (
        "set rulebase security rules \"{rid}\" application [ <APPROVED_APP_ID> ]\n# Commit after App-ID log validation",
        "set rulebase security rules \"{rid}\" application any",
        "show rulebase security rules \"{rid}\" application",
    ),
    ("palo alto", "RB-024"): (
        "set rulebase security rules \"{rid}\" profile-setting group \"<STRICT_PROFILE_GROUP>\"",
        "delete rulebase security rules \"{rid}\" profile-setting",
        "show rulebase security rules \"{rid}\" profile-setting",
    ),
    ("palo alto", "ADM-002"): (
        "set deviceconfig system service disable-http yes\nset deviceconfig system service disable-telnet yes\nset deviceconfig system service disable-snmp yes",
        "set deviceconfig system service disable-http no",
        "show deviceconfig system service",
    ),
    ("palo alto", "ADM-008"): (
        "set deviceconfig setting management idle-timeout 10",
        "set deviceconfig setting management idle-timeout 60",
        "show deviceconfig setting management idle-timeout",
    ),
    ("palo alto", "ADM-009"): (
        "set mgt-config password-complexity enabled yes minimum-length 14 minimum-uppercase-letters 1 minimum-lowercase-letters 1 minimum-numeric-letters 1 minimum-special-characters 1",
        "set mgt-config password-complexity enabled no",
        "show mgt-config password-complexity",
    ),
    ("palo alto", "DEF-PA-001"): (
        "set deviceconfig setting management idle-timeout 10",
        "set deviceconfig setting management idle-timeout 60",
        "show deviceconfig setting management idle-timeout",
    ),
    ("palo alto", "DEF-PA-002"): (
        "set mgt-config password-complexity enabled yes minimum-length 14",
        "set mgt-config password-complexity enabled no",
        "show mgt-config password-complexity",
    ),
    ("palo alto", "LOG-001"): (
        "set shared log-settings syslog \"<SIEM_PROFILE>\" server \"<SIEM_HOST>\" server <SIEM_IP> transport SSL port 6514 format IETF",
        "# Remove syslog profile reference before reverting",
        "show shared log-settings syslog",
    ),
    ("palo alto", "VPN-001"): (
        "set network ike gateway \"{target}\" protocol version ikev2",
        "set network ike gateway \"{target}\" protocol version ikev1",
        "show network ike gateway \"{target}\" protocol",
    ),
    # --- Cisco ASA / FTD ---
    ("cisco", "ADM-002"): (
        "no telnet 0.0.0.0 0.0.0.0 inside\nssh version 2\nno snmp-server community <REDACTED>",
        "# Restore from encrypted change-control backup if required",
        "show running-config telnet\nshow running-config ssh",
    ),
    ("cisco", "ADM-006"): (
        "ssh <JUMP_HOST_IP> 255.255.255.255 management\nhttp <JUMP_HOST_IP> 255.255.255.255 management",
        "# Re-add previous authorized subnet entries if rollback required",
        "show running-config ssh\nshow running-config http",
    ),
    ("cisco", "ADM-013"): (
        "ssh version 2\nssl server-version tlsv1.2",
        "# Restore previous SSH/TLS configuration only under emergency ticket",
        "show running-config ssh\nshow running-config ssl",
    ),
    ("cisco", "DEF-ASA-001"): (
        "ssh version 2",
        "no ssh version 2",
        "show running-config ssh version",
    ),
    ("cisco", "RB-001"): (
        "no access-list <ACL_NAME> extended permit ip any any\n# Replace with explicit host/subnet/port ACEs first",
        "# Re-apply backed-up ACE only if outage occurs during change window",
        "show access-list <ACL_NAME>",
    ),
    ("cisco", "LOG-001"): (
        "logging enable\nlogging host <MGMT_IF> <SIEM_IP> 6/6514 secure\nlogging trap informational",
        "no logging host <MGMT_IF> <SIEM_IP>",
        "show logging",
    ),
    ("cisco", "VPN-003"): (
        "crypto ikev2 policy 10\n  encryption aes-gcm-256\n  integrity sha384\n  group 20\n  prf sha384",
        "# Restore prior IKE policy compatible with remote peer",
        "show running-config crypto ikev2 policy",
    ),
    # --- Juniper SRX ---
    ("juniper", "RB-001"): (
        "deactivate security policies from-zone <SRC> to-zone <DST> policy {rid}",
        "activate security policies from-zone <SRC> to-zone <DST> policy {rid}",
        "show configuration security policies | display set | match {rid}",
    ),
    ("juniper", "RB-012"): (
        "set security policies from-zone <SRC> to-zone <DST> policy {rid} then log session-init session-close",
        "delete security policies from-zone <SRC> to-zone <DST> policy {rid} then log",
        "show configuration security policies | display set | match {rid}",
    ),
    ("juniper", "ADM-002"): (
        "delete system services telnet\ndelete system services web-management http\nset system services ssh protocol-version v2",
        "# Restore from rollback configuration (`rollback 1`)",
        "show configuration system services",
    ),
    ("juniper", "DEF-SRX-001"): (
        "set system login class secops idle-timeout 10",
        "delete system login class secops idle-timeout",
        "show configuration system login class",
    ),
    ("juniper", "VPN-001"): (
        "set security ike policy <IKE_POLICY> mode main\nset security ike gateway <GW> version v2-only",
        "rollback 1",
        "show security ike security-associations",
    ),
    # --- Check Point Quantum ---
    ("check point", "RB-001"): (
        "# In SmartConsole or mgmt_cli:\nmgmt_cli set access-rule layer \"Network\" rule-number {rid} enabled false --domain <DOMAIN>\n# Publish & install policy after creating least-privilege replacement",
        "mgmt_cli set access-rule layer \"Network\" rule-number {rid} enabled true",
        "mgmt_cli show access-rule layer \"Network\" rule-number {rid}",
    ),
    ("check point", "RB-012"): (
        "mgmt_cli set access-rule layer \"Network\" rule-number {rid} track.type \"Log\"",
        "mgmt_cli set access-rule layer \"Network\" rule-number {rid} track.type \"None\"",
        "mgmt_cli show access-rule layer \"Network\" rule-number {rid}",
    ),
    ("check point", "ADM-002"): (
        "clish -c 'set web ssl-port 443' -c 'save config'\n# Disable legacy HTTP/Telnet in Gaia portal & restrict allowed-clients",
        "# Revert Gaia configuration snapshot",
        "clish -c 'show web daemon-enable'",
    ),
    # --- Sophos XGS ---
    ("sophos", "RB-001"): (
        "# In SFOS WebAdmin / API XML: Disable rule '{rid}' after creating scoped replacement with Log traffic enabled",
        "# Re-enable rule '{rid}' under change control",
        "# Verify via Sophos API FirewallRule GET",
    ),
    ("sophos", "ADM-001"): (
        "# In Administration > Device access: uncheck HTTPS, SSH, SNMP, and Ping on WAN zone",
        "# Re-enable only required zone management services",
        "# Confirm external port scan shows mgmt ports closed",
    ),
    # --- pfSense / OPNsense ---
    ("pfsense", "RB-001"): (
        "# In WebGUI Firewall > Rules: disable or narrow rule '{rid}' to explicit source/dest aliases and ports; enable Log packets",
        "# Restore XML config backup under Diagnostics > Backup & Restore",
        "# Inspect `/tmp/rules.debug` or `pfctl -sr`",
    ),
    ("opnsense", "RB-001"): (
        "# In WebGUI Firewall > Rules: disable or narrow rule '{rid}' and enable logging",
        "# Restore config revision under System > Configuration > History",
        "# Inspect `pfctl -sr`",
    ),
    # --- MikroTik RouterOS ---
    ("mikrotik", "ADM-002"): (
        "/ip service disable telnet,ftp,www,api,api-ssl\n/ip service set ssh address=<JUMP_HOST_IP>/32\n/ip service set winbox address=<JUMP_HOST_IP>/32",
        "/ip service set ssh,winbox address=0.0.0.0/0",
        "/ip service print detail",
    ),
    ("mikrotik", "DEF-MTK-001"): (
        "/ip service disable telnet,ftp,www,api\n/ip service set ssh,winbox address=<JUMP_HOST_IP>/32",
        "# Restore encrypted `/export` backup snapshot",
        "/ip service print detail",
    ),
    ("mikrotik", "DEF-MTK-002"): (
        "# Isolate management interface to OOB VLAN behind MFA bastion or configure RADIUS MFA:\n/user aaa set use-radius=yes",
        "/user aaa set use-radius=no",
        "/user aaa print",
    ),
    # --- AWS Network Firewall ---
    ("aws", "RB-001"): (
        "# Update AWS Network Firewall rule group JSON/Terraform to replace ANY/ANY with explicit CIDR + port rules (never auto-applied)",
        "# Revert Terraform state / rule-group update token",
        "aws network-firewall describe-rule-group --rule-group-arn <ARN>",
    ),
}


def generate_remediation_snippets(finding: Finding) -> dict[str, str]:
    """Produce advisory-only vendor CLI apply, rollback, and verification commands (M59)."""
    v_low = finding.asset_vendor.lower()
    rid = finding.rule_id or "<RULE_ID>"
    target = finding.target or "<TARGET>"
    cid = finding.check_id

    for (v_key, lib_cid), (apply_tpl, rollback_tpl, verify_tpl) in _LIBRARY.items():
        if v_key in v_low and cid == lib_cid:
            return {
                "apply": apply_tpl.format(rid=rid, target=target),
                "rollback": rollback_tpl.format(rid=rid, target=target),
                "verify": verify_tpl.format(rid=rid, target=target),
                "disclaimer": _DISCLAIMER,
            }

    return {
        "apply": f"# Manual remediation required for {finding.asset_vendor} / {cid}: {finding.recommendation}",
        "rollback": "# Restore pre-change verified encrypted backup snapshot.",
        "verify": f"# Re-export configuration and re-run `tirfirewall retest` to confirm {cid} is closed.",
        "disclaimer": "ADVISORY ONLY — No automated execution supported or permitted in v1.0.0.",
    }
