from __future__ import annotations

"""
TIRad v1.0.0 Authoritative Finding Catalog & Manual-Pentest Enricher.

Populates all 13 mandatory Definition-of-Done fields PLUS consulting-grade
delivery attributes: CWE, CVSS, Likelihood, Remediation Effort, Owner Team,
Official References, and copy-paste read-only Validation Steps.
"""

from typing import Any, Dict, List, Optional, Tuple

from tirad.core.schema import Finding, REQUIRED_FINDING_FIELDS

_OWNER_BY_MODULE: Dict[str, str] = {
    "TIRAD-ACL": "Active Directory / IAM Team",
    "TIRAD-ADCS": "PKI & Active Directory Team",
    "TIRAD-LDAP": "Active Directory Operations",
    "TIRAD-KRB": "Active Directory / IAM Team",
    "TIRAD-POSTURE": "Active Directory Operations",
    "TIRAD-GPO": "Active Directory / Group Policy Team",
    "TIRAD-LAPS": "Endpoint & AD Operations",
    "TIRAD-TRUST": "Enterprise Identity Architecture",
    "TIRAD-DRIFT": "IAM Governance / SOC",
    "TIRAD-LIFE": "IAM / HR Operations",
    "TIRAD-AUTH": "Active Directory Architecture",
    "TIRAD-ENTRA": "Cloud & Hybrid Identity Team",
    "TIRAD-CORR": "Active Directory / IAM Team",
    "TIRNET-SMB": "Windows Systems Engineering",
    "TIRNET-TLS": "PKI / Platform Engineering",
    "TIRNET-NTLM": "Active Directory & Network Security",
    "TIRNET-SVC": "Windows / Database Engineering",
    "TIRNET-SEG": "Network Security / Firewall Team",
    "TIRNET-DNS": "DNS / Network Operations",
    "TIRNET-SNMP": "Network Engineering",
    "TIRNET-PROTO": "Infrastructure Engineering",
    "TIRNET-IPV6": "Network Architecture & Security",
    "TIRNET-EP": "Endpoint Security / Desktop Eng",
}

_REFS_BY_MODULE: Dict[str, List[str]] = {
    "TIRAD-ADCS": ["https://attack.mitre.org/techniques/T1649/", "https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/"],
    "TIRAD-ACL": ["https://attack.mitre.org/techniques/T1098/", "https://attack.mitre.org/techniques/T1003/006/"],
    "TIRAD-KRB": ["https://attack.mitre.org/techniques/T1558/", "https://learn.microsoft.com/en-us/windows-server/security/kerberos/"],
    "TIRAD-LDAP": ["https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/enable-ldap-signing-in-windows-server"],
    "TIRAD-LAPS": ["https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-overview"],
    "TIRAD-GPO": ["https://attack.mitre.org/techniques/T1484/001/", "https://www.cisecurity.org/benchmark/microsoft_windows_server"],
    "TIRAD-TRUST": ["https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2003/cc755321(v=ws.10)"],
    "TIRNET-SMB": ["https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing-overview"],
    "TIRNET-SEG": ["https://learn.microsoft.com/en-us/security/privileged-access-workstations/privileged-access-access-model"],
}

CHECK_CATALOG: Dict[str, Dict[str, Any]] = {
    "TIRAD-LDAP-001": {
        "module": "TIRAD-LDAP", "effort": "Quick Win",
        "impact": "Anonymous LDAP reads disclose directory users, groups, OUs, and policy metadata to unauthenticated internal hosts.",
        "mitre_attack": ["T1087.002", "T1069.002", "T1018"],
        "validation_steps": [
            "Query RootDSE anonymously via read-only LDAP bind check against the in-scope DC.",
            "Check dSHeuristics attribute (7th char != '2') read-only via ADSI/Get-ADObject.",
        ],
    },
    "TIRAD-LDAP-002": {
        "module": "TIRAD-LDAP", "effort": "Short-Term",
        "impact": "Unsigned LDAP permits tampering and NTLM-to-LDAP relay escalation toward directory objects.",
        "mitre_attack": ["T1557.001", "T1098"],
        "validation_steps": [
            "Read-only: Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters' -Name LDAPServerIntegrity (expect 2).",
            "Review Security Event ID 2889 on Domain Controllers for remaining unsigned binds.",
        ],
    },
    "TIRAD-LDAP-003": {
        "module": "TIRAD-LDAP", "effort": "Short-Term",
        "impact": "Missing LDAPS Channel Binding (CBT) exposes LDAPS authentication to NTLM relay.",
        "mitre_attack": ["T1557.001", "T1098"],
        "validation_steps": [
            "Read-only: Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters' -Name LdapEnforceChannelBinding (expect 2).",
            "Audit Event IDs 3039-3041 before switching enforcement mode.",
        ],
    },
    "TIRAD-LDAP-004": {
        "module": "TIRAD-LDAP", "effort": "Medium-Term",
        "impact": "Cleartext LDAP simple binds expose credentials in transit to passive network capture.",
        "mitre_attack": ["T1040", "T1552.001"],
        "validation_steps": [
            "Verify LDAPS (TCP/636) is reachable with a valid enterprise CA certificate.",
            "Inspect Event ID 2889 to identify legacy clients issuing cleartext simple binds.",
        ],
    },
    "TIRAD-LDAP-005": {
        "module": "TIRAD-LDAP", "effort": "Quick Win",
        "impact": "Untrusted or expired LDAPS certificates undermine server identity verification.",
        "mitre_attack": ["T1557"],
        "validation_steps": ["Inspect certificate chain, expiration, and SANs on TCP/636 via read-only TLS handshake."],
    },
    "TIRAD-KRB-001": {
        "module": "TIRAD-KRB", "effort": "Medium-Term",
        "impact": "Enabled non-gMSA user accounts with SPNs expose Kerberos service ticket encryption posture to offline analysis.",
        "mitre_attack": ["T1558.003"],
        "validation_steps": [
            "Read-only: inspect servicePrincipalName, adminCount, and msDS-SupportedEncryptionTypes attributes.",
            "Verify migration to gMSA or AES256 + 25+ char rotated secrets.",
        ],
    },
    "TIRAD-KRB-002": {
        "module": "TIRAD-KRB", "effort": "Quick Win",
        "impact": "Disabled Kerberos pre-authentication allows unauthenticated retrieval of AS-REP material.",
        "mitre_attack": ["T1558.004"],
        "validation_steps": ["Verify userAccountControl bit 0x400000 (DONT_REQ_PREAUTH) is cleared on every listed account."],
    },
    "TIRAD-KRB-003": {
        "module": "TIRAD-KRB", "effort": "Medium-Term",
        "impact": "Legacy DES or RC4-only Kerberos encryption weakens ticket cryptography.",
        "mitre_attack": ["T1558.003", "T1558"],
        "validation_steps": ["Read msDS-SupportedEncryptionTypes and GPO Kerberos allowed encryption policy."],
    },
    "TIRAD-ACL-001": {
        "module": "TIRAD-ACL", "effort": "Quick Win",
        "impact": "Excessive non-Tier-0 ACL control rights enable password resets, DACL takeover, Shadow Credentials, RBCD, or DCSync ACL abuse.",
        "mitre_attack": ["T1098", "T1003.006", "T1222.001"],
        "validation_steps": [
            "Re-read nTSecurityDescriptor ACEs read-only via ADSI/Get-Acl and confirm approved delegation.",
            "Verify replication rights belong exclusively to Tier-0 DCs/approved sync accounts.",
        ],
    },
    "TIRAD-ACL-002": {
        "module": "TIRAD-ACL", "effort": "Short-Term",
        "impact": "Nested-group memberships and indirect ACL rights create transitive escalation paths to Tier-0 objects.",
        "mitre_attack": ["T1098", "T1484.001"],
        "validation_steps": ["Enumerate transitive group memberships read-only and validate effective rights prior to remediation."],
    },
    "TIRAD-ACL-DCSYNC": {
        "module": "TIRAD-ACL", "effort": "Quick Win",
        "impact": "A non-Tier-0 principal holding both DS-Replication-Get-Changes and DS-Replication-Get-Changes-All can replicate domain secrets (read-only ACL audit).",
        "mitre_attack": ["T1003.006"],
        "validation_steps": ["Read domain root nTSecurityDescriptor ACEs for GUIDs 1131f6aa/1131f6ad read-only (never execute DCSync)."],
    },
    "TIRAD-ACL-SHADOW": {
        "module": "TIRAD-ACL", "effort": "Quick Win",
        "impact": "Write access to msDS-KeyCredentialLink allows unauthorized key-credential enrollment against target principals.",
        "mitre_attack": ["T1098.005"],
        "validation_steps": ["Inspect ACEs covering msDS-KeyCredentialLink (GUID 5b47d60f-6090-40b2-9f37-2a4de88f3063) read-only."],
    },
    "TIRAD-ACL-RBCD": {
        "module": "TIRAD-ACL", "effort": "Quick Win",
        "impact": "Write access to msDS-AllowedToActOnBehalfOfOtherIdentity enables resource-based constrained delegation takeover.",
        "mitre_attack": ["T1098", "T1558"],
        "validation_steps": ["Inspect msDS-AllowedToActOnBehalfOfOtherIdentity value and write ACEs read-only on target computer objects."],
    },
    "TIRAD-ACL-GMSA": {
        "module": "TIRAD-ACL", "effort": "Quick Win",
        "impact": "Overly broad read delegation on gMSA managed-password principals exposes service identities beyond intended hosts (ACL metadata only).",
        "mitre_attack": ["T1552", "T1098"],
        "validation_steps": ["Inspect PrincipalsAllowedToRetrieveManagedPassword on affected gMSAs read-only (never read msDS-ManagedPassword)."],
    },
    "TIRAD-ACL-SCRIPT": {
        "module": "TIRAD-ACL", "effort": "Quick Win",
        "impact": "Write access to user scriptPath/homeDirectory allows logon-script hijack execution when targeted users sign in.",
        "mitre_attack": ["T1037.001", "T1098"],
        "validation_steps": ["Inspect WriteProperty ACEs covering scriptPath/homeDirectory attributes read-only."],
    },
    "TIRAD-ACL-DELEG": {
        "module": "TIRAD-ACL", "effort": "Quick Win",
        "impact": "Write access to msDS-AllowedToDelegateTo or msPKI flags enables unauthorized delegation or certificate template weakening.",
        "mitre_attack": ["T1098", "T1558"],
        "validation_steps": ["Inspect ACEs covering msDS-AllowedToDelegateTo / msPKI-Certificate-Name-Flag read-only."],
    },
    "TIRAD-ADCS-001": {"module": "TIRAD-ADCS", "effort": "Quick Win", "impact": "ESC1 templates permit low-privileged enrollees to supply arbitrary SANs for authentication certificates without manager approval.", "mitre_attack": ["T1649"], "validation_steps": ["Inspect msPKI-Certificate-Name-Flag, EKUs, enrollment ACLs, and approval flags read-only (do not request certificates)."]},
    "TIRAD-ADCS-002": {"module": "TIRAD-ADCS", "effort": "Quick Win", "impact": "ESC2/ESC3 templates grant overly broad Any-Purpose or Enrollment-Agent EKUs to low-privileged accounts.", "mitre_attack": ["T1649"], "validation_steps": ["Read pKIExtendedKeyUsage and authorized-signature requirements on listed certificate templates."]},
    "TIRAD-ADCS-003": {"module": "TIRAD-ADCS", "effort": "Quick Win", "impact": "ESC4 template ACL flaws let low-privileged principals alter template flags to introduce ESC1 conditions.", "mitre_attack": ["T1649", "T1222.001"], "validation_steps": ["Inspect template DACLs under CN=Certificate Templates,CN=Public Key Services read-only."]},
    "TIRAD-ADCS-004": {"module": "TIRAD-ADCS", "effort": "Quick Win", "impact": "ESC6/ESC7 CA flags or ManageCA/ManageCertificates ACLs permit domain-wide certificate abuse.", "mitre_attack": ["T1649"], "validation_steps": ["Read-only: certutil -getreg policy\\EditFlags and inspect CA security permissions."]},
    "TIRAD-ADCS-005": {"module": "TIRAD-ADCS", "effort": "Short-Term", "impact": "ESC8 HTTP or non-EPA web enrollment exposes CA authentication to NTLM relay escalation.", "mitre_attack": ["T1649", "T1557.001"], "validation_steps": ["Check IIS TLS bindings and Extended Protection for Authentication settings on /certsrv/ read-only."]},
    "TIRAD-ADCS-006": {"module": "TIRAD-ADCS", "effort": "Short-Term", "impact": "ESC9-ESC16 advanced ADCS template/CA hygiene weaknesses allow certificate-mapping or policy bypass escalation.", "mitre_attack": ["T1649"], "validation_steps": ["Review StrongCertificateBindingEnforcement, CT_FLAG_NO_SECURITY_EXTENSION, and CA AuditFilter read-only."]},
    "TIRAD-GPO-001": {"module": "TIRAD-GPO", "effort": "Quick Win", "impact": "Excessive GPO write or gpLink rights let non-Tier-0 principals modify policy applied to Tier-0 assets.", "mitre_attack": ["T1484.001"], "validation_steps": ["Inspect GPO DACLs and SYSVOL folder ACLs read-only for non-Tier-0 write rights."]},
    "TIRAD-GPO-002": {"module": "TIRAD-GPO", "effort": "Quick Win", "impact": "Legacy GPP cpassword entries stored in SYSVOL expose recoverable credentials to domain users.", "mitre_attack": ["T1552.006"], "validation_steps": ["Check SYSVOL XML metadata for cpassword attribute presence read-only (never decrypt or store values)."]},
    "TIRAD-GPO-XML": {"module": "TIRAD-GPO", "effort": "Short-Term", "impact": "Legacy SYSVOL GPP XML configurations (Groups/Services/ScheduledTasks/Drives) may push broad local-admin membership or stale credentials.", "mitre_attack": ["T1552.006", "T1484.001"], "validation_steps": ["Inspect flagged SYSVOL GPP XML metadata read-only and verify local-admin mappings."]},
    "TIRAD-GPO-HARDEN": {"module": "TIRAD-GPO", "effort": "Quick Win", "impact": "High-risk GPO registry settings (AlwaysInstallElevated / WDigest UseLogonCredential) weaken endpoint privilege & credential hygiene.", "mitre_attack": ["T1548.002", "T1003"], "validation_steps": ["Verify AlwaysInstallElevated=0 and WDigest UseLogonCredential=0 in GPO registry settings read-only."]},
    "TIRAD-POSTURE-002": {"module": "TIRAD-POSTURE", "effort": "Short-Term", "impact": "Weak password length, complexity, or lockout thresholds raise credential guessing risk.", "mitre_attack": ["T1110.003", "T1110"], "validation_steps": ["Inspect Default Domain Policy and Fine-Grained Password Policies (PSOs) read-only."]},
    "TIRAD-POSTURE-003": {"module": "TIRAD-POSTURE", "effort": "Short-Term", "impact": "Excessive privileged group membership expands Tier-0 blast radius.", "mitre_attack": ["T1078.002", "T1098"], "validation_steps": ["Enumerate direct and nested members of Tier-0 groups read-only and reconcile against PAM roster."]},
    "TIRAD-POSTURE-004": {"module": "TIRAD-POSTURE", "effort": "Quick Win", "impact": "Stale enabled accounts or active Guest access expand unauthorized access exposure.", "mitre_attack": ["T1078.002"], "validation_steps": ["Read lastLogonTimestamp and Guest account userAccountControl flags read-only."]},
    "TIRAD-POSTURE-005": {"module": "TIRAD-POSTURE", "effort": "Medium-Term", "impact": "Unconstrained delegation or S4U2Self protocol transition allows delegated identity impersonation.", "mitre_attack": ["T1558", "T1078.002"], "validation_steps": ["Read userAccountControl (0x80000 / 0x1000000) and msDS-AllowedToDelegateTo attributes read-only."]},
    "TIRAD-POSTURE-006": {"module": "TIRAD-POSTURE", "effort": "Medium-Term", "impact": "Domain trusts without SID filtering or selective auth allow cross-domain privilege propagation.", "mitre_attack": ["T1482", "T1134.005"], "validation_steps": ["Inspect trustedDomain trustAttributes bitmasks read-only for quarantine/selective auth flags."]},
    "TIRAD-POSTURE-008": {"module": "TIRAD-POSTURE", "effort": "Short-Term", "impact": "Stale krbtgt password age (>180 days) prolongs exposure if signing keys were ever compromised.", "mitre_attack": ["T1558.001"], "validation_steps": ["Check krbtgt pwdLastSet read-only and schedule two staggered resets >=10 hours apart."]},
    "TIRAD-POSTURE-009": {"module": "TIRAD-POSTURE", "effort": "Quick Win", "impact": "Non-zero ms-DS-MachineAccountQuota enables low-privileged users to create machine accounts for RBCD/SPN chains.", "mitre_attack": ["T1136.002", "T1558"], "validation_steps": ["Read ms-DS-MachineAccountQuota on the domain root object read-only (expected: 0)."]},
    "TIRAD-POSTURE-010": {"module": "TIRAD-POSTURE", "effort": "Short-Term", "impact": "Unexpected SIDHistory attributes may carry stale or cross-domain privileged SIDs.", "mitre_attack": ["T1134.005"], "validation_steps": ["Inspect sIDHistory attribute values read-only against approved migration records."]},
    "TIRAD-POSTURE-011": {"module": "TIRAD-POSTURE", "effort": "Quick Win", "impact": "Enabled Print Spooler, WebClient, or legacy EFSRPC services on Tier-0 hosts increase coercion surface (passive check only).", "mitre_attack": ["T1557.001", "T1187"], "validation_steps": ["Inspect Spooler/WebClient service StartupType and RPC filters read-only on DCs and Tier-0 hosts."]},
    "TIRAD-TRUST-001": {"module": "TIRAD-TRUST", "effort": "Medium-Term", "impact": "Disabled SID filtering (quarantine) permits cross-domain SIDHistory privilege risks across trusts.", "mitre_attack": ["T1134.005", "T1482"], "validation_steps": ["Inspect trustedDomain trustAttributes read-only (verify quarantine flag is enabled)."]},
    "TIRAD-TRUST-002": {"module": "TIRAD-TRUST", "effort": "Medium-Term", "impact": "Missing Selective Authentication lets trusted-domain principals authenticate broadly across resources.", "mitre_attack": ["T1482", "T1078.002"], "validation_steps": ["Verify Selective Authentication is enabled on external/forest trusts read-only."]},
    "TIRAD-TRUST-003": {"module": "TIRAD-TRUST", "effort": "Medium-Term", "impact": "RC4-only trust crypto or cross-trust TGT delegation expands cross-forest Kerberos delegation risk.", "mitre_attack": ["T1558", "T1482"], "validation_steps": ["Confirm AES128/AES256 support and review EnableTGTDelegation flag read-only."]},
    "TIRNET-SMB-001": {"module": "TIRNET-SMB", "effort": "Short-Term", "impact": "Missing SMB signing permits NTLM relay and tampering against reachable hosts.", "mitre_attack": ["T1557.001", "T1021.002"], "validation_steps": ["Repeat read-only SMB2 Negotiate check inside approved scope after GPO enforcement."]},
    "TIRNET-SMB-002": {"module": "TIRNET-SMB", "effort": "Quick Win", "impact": "Enabled SMBv1 exposes hosts to legacy unpatched remote protocol flaws.", "mitre_attack": ["T1210", "T1021.002"], "validation_steps": ["Read-only: Get-SmbServerConfiguration | Select EnableSMB1Protocol."]},
    "TIRNET-NTLM-002": {"module": "TIRNET-NTLM", "effort": "Short-Term", "impact": "Combined SMB/LDAP signing or CBT gaps create viable internal NTLM relay chains to Tier-0 services.", "mitre_attack": ["T1557.001"], "validation_steps": ["Correlate SMB signing, LDAP signing, and LDAPS CBT registry values read-only (zero live relay)."]},
    "TIRNET-SEG-001": {"module": "TIRNET-SEG", "effort": "Strategic", "impact": "Flat east-west reachability from user/DMZ zones to critical ports increases lateral-movement blast radius.", "mitre_attack": ["T1021", "T1046"], "validation_steps": ["Validate firewall ACLs and VLAN routing rules restricting access to protected ports read-only."]},
    "TIRNET-DNS-001": {"module": "TIRNET-DNS", "effort": "Quick Win", "impact": "Enabled LLMNR/NBT-NS/mDNS/WPAD or unauthenticated dynamic DNS updates weaken internal name integrity.", "mitre_attack": ["T1557.001"], "validation_steps": ["Read GPO policies for LLMNR (EnableMulticast=0), NetBIOS node options, WPAD, and ADIDNS dynamic updates."]},
    "TIRNET-DNS-AXFR": {"module": "TIRNET-DNS", "effort": "Quick Win", "impact": "Unrestricted zone transfers (AXFR) disclose internal hostnames, services, and network topology.", "mitre_attack": ["T1018", "T1046"], "validation_steps": ["Inspect DNS zone transfer ACL settings read-only to verify only authorized secondary DNS servers are listed."]},
    "TIRNET-DNS-DYN": {"module": "TIRNET-DNS", "effort": "Quick Win", "impact": "Insecure dynamic DNS updates allow untrusted internal hosts to alter or hijack internal DNS records.", "mitre_attack": ["T1557.001", "T1098"], "validation_steps": ["Confirm ADIDNS dynamic updates are set to Secure Only via DNS server zone properties."]},
    "TIRNET-DNS-STALE": {"module": "TIRNET-DNS", "effort": "Medium-Term", "impact": "Stale or dangling DNS records increase confusion, routing errors, and internal takeover risk.", "mitre_attack": ["T1018", "T1584.001"], "validation_steps": ["Review DNS Aging/Scavenging settings and verify listed records against active asset inventory."]},
    "TIRNET-SNMP-001": {"module": "TIRNET-SNMP", "effort": "Short-Term", "impact": "SNMPv1/v2c transmit community credentials and telemetry in cleartext across the internal network.", "mitre_attack": ["T1040", "T1018"], "validation_steps": ["Confirm SNMPv1/v2c are disabled and only SNMPv3 authPriv is active."]},
    "TIRNET-SNMP-002": {"module": "TIRNET-SNMP", "effort": "Quick Win", "impact": "Default or weak SNMP community strings allow unauthorized device telemetry reads or reconfiguration.", "mitre_attack": ["T1078.001"], "validation_steps": ["Verify SNMP device config no longer defines default community names (never echo secret values)."]},
    "TIRNET-SNMP-003": {"module": "TIRNET-SNMP", "effort": "Quick Win", "impact": "SNMP Read-Write access allows unauthorized configuration changes on network and management devices.", "mitre_attack": ["T1565.001", "T1098"], "validation_steps": ["Confirm SNMP access views are restricted to Read-Only and management-plane ACLs."]},
    "TIRNET-SNMP-004": {"module": "TIRNET-SNMP", "effort": "Short-Term", "impact": "SNMPv3 without authPriv or with weak MD5/DES algorithms weakens authentication and confidentiality.", "mitre_attack": ["T1040"], "validation_steps": ["Inspect SNMPv3 user security level and verify SHA-256 + AES-128/256."]},
    "TIRNET-IMP-NMAP": {"module": "TIRNET-IMPORT", "effort": "Informational", "impact": "Informational import record feeding Nmap XML discovery data into tirad.db and TIRAD-M19.", "mitre_attack": ["T1046"], "validation_steps": ["Reconcile imported host count and open ports against the Nmap XML source file."]},
    "TIRNET-IMP-MASSCAN": {"module": "TIRNET-IMPORT", "effort": "Informational", "impact": "Informational import record feeding Masscan port discovery data into tirad.db and TIRAD-M19.", "mitre_attack": ["T1046"], "validation_steps": ["Reconcile imported host/port counts against the Masscan output source file."]},
    "TIRAD-IMP-BH": {"module": "TIRAD-IMPORT", "effort": "Informational", "impact": "Informational import record feeding SharpHound v4/v5 graph objects into AD audits, TIRAD-M19, and tirad.db.", "mitre_attack": ["T1087.002", "T1069.002"], "validation_steps": ["Confirm imported object counts match the SharpHound JSON metadata totals."]},
    "TIRAD-SCOPE-001": {"module": "TIRAD-SCOPE", "effort": "Informational", "impact": "Governance confirmation that excluded or out-of-scope targets were blocked before network contact.", "mitre_attack": ["N/A"], "validation_steps": ["Compare blocked target entries in scope_audit_evidence.json against approved engagement scope."]},
}

_PREFIX_MITRE: Dict[str, str] = {
    "TIRAD-LDAP": "T1087.002", "TIRAD-KRB": "T1558", "TIRAD-ACL": "T1098",
    "TIRAD-ADCS": "T1649", "TIRAD-GPO": "T1484.001", "TIRAD-POSTURE": "T1078.002",
    "TIRAD-TRUST": "T1482", "TIRAD-ENTRA": "T1078.004", "TIRAD-LIFE": "T1078.002",
    "TIRAD-LAPS": "T1552", "TIRAD-DRIFT": "T1098", "TIRAD-AUTH": "T1558",
    "TIRAD-CORR": "T1078.002", "TIRAD-SCOPE": "N/A", "TIRAD-IMPORT": "T1087.002",
    "TIRNET-DISC": "T1046", "TIRNET-SMB": "T1021.002", "TIRNET-TLS": "T1040",
    "TIRNET-NTLM": "T1557.001", "TIRNET-SVC": "T1046", "TIRNET-SEG": "T1021",
    "TIRNET-DNS": "T1557.001", "TIRNET-SNMP": "T1040", "TIRNET-EP": "T1003",
    "TIRNET-PROTO": "T1021", "TIRNET-IPV6": "T1557.001", "TIRNET-SCOPE": "N/A",
    "TIRNET-IMPORT": "T1046",
}

_LIKELIHOOD_BY_SEV = {"Critical": "High", "High": "High", "Medium": "Medium", "Low": "Low", "Info": "N/A"}


def _prefix(finding_id: str) -> str:
    parts = str(finding_id or "").upper().split("-")
    return "-".join(parts[:2]) if len(parts) >= 2 else str(finding_id or "").upper()


def enrich_findings(
    findings: List[Finding],
    *,
    attack_paths: Optional[Dict[str, Any]] = None,
) -> List[Finding]:
    """Ensure every Finding satisfies the 13-field DoD plus consulting-grade report metadata."""
    paths = list((attack_paths or {}).get("paths") or [])
    for f in findings:
        fid = str(f.finding_id or "").upper()
        pref = _prefix(fid)
        meta = CHECK_CATALOG.get(fid) or {}

        if not f.module:
            f.module = str(meta.get("module") or pref or "TIRAD")
        if not f.impact:
            f.impact = str(meta.get("impact") or f"Configuration weakness '{fid}' on '{f.asset}' may increase internal or Tier-0 exposure.")
        if not f.mitre_attack:
            f.mitre_attack = list(meta.get("mitre_attack") or [_PREFIX_MITRE.get(pref, "N/A")])
        if not f.remediation:
            f.remediation = f"Remediate '{fid}' on '{f.asset}' following least-privilege and CIS/Microsoft Security Baselines."
        if not f.validation_steps:
            f.validation_steps = list(meta.get("validation_steps") or [
                f"Verify '{fid}' setting read-only on '{f.asset}' inside approved scope.",
                "Re-run TIRad after remediation to collect updated hashed evidence.",
            ])
        if not f.cwe and f.evidence.get("cwe"):
            f.cwe = str(f.evidence["cwe"])
        if not f.cvss and f.evidence.get("cvss") is not None:
            try:
                f.cvss = float(f.evidence["cvss"])
            except (TypeError, ValueError):
                f.cvss = 0.0
        if not f.effort:
            f.effort = str(meta.get("effort") or ("Short-Term" if f.severity.value in ("Critical", "High") else "Medium-Term"))
        if not f.owner_team:
            f.owner_team = _OWNER_BY_MODULE.get(f.module, "Security & Infrastructure Team")
        if not f.likelihood:
            f.likelihood = _LIKELIHOOD_BY_SEV.get(f.severity.value, "Medium")
        if not f.references:
            f.references = list(_REFS_BY_MODULE.get(f.module, ["https://attack.mitre.org/"]))

        if not f.attack_path_ref or f.attack_path_ref == "NONE":
            refs: List[str] = []
            for p in paths:
                for hop in p.get("hops") or []:
                    if fid and fid in str(hop.get("evidence_ref") or ""):
                        pid = str(p.get("path_id") or "")
                        if pid and pid not in refs:
                            refs.append(pid)
            f.attack_path_ref = ",".join(refs[:5]) if refs else "NONE"
        f.refresh_evidence_hash()
    return findings


def validate_finding_dod(finding: Finding) -> Tuple[bool, List[str]]:
    data = finding.to_dict()
    missing: List[str] = []
    for key in REQUIRED_FINDING_FIELDS:
        val = data.get(key)
        if val is None or val == "" or val == [] or val == {}:
            missing.append(key)
    return len(missing) == 0, missing
