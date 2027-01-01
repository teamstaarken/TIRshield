"""HA & configuration backup assessment engine (Module M14)."""

from __future__ import annotations

from tirfirewall.core.constants import RiskDomain, Severity
from tirfirewall.core.finding import Finding, RecoveryReadinessReport
from tirfirewall.core.models import NormalizedFirewallConfig


def _mk(
    norm: NormalizedFirewallConfig,
    check_id: str,
    title: str,
    severity: Severity,
    target: str,
    obs: str,
    ev: str,
    impact: str,
    rec: str,
    manual: bool = False,
) -> Finding:
    return Finding(
        check_id=check_id,
        module_id="M14",
        title=title,
        asset_id=norm.asset.asset_id,
        asset_hostname=norm.asset.hostname,
        asset_vendor=norm.asset.vendor,
        asset_model=norm.asset.model or norm.asset.platform,
        asset_ip=norm.asset.management_ip,
        target=target,
        severity=severity,
        risk_domain=RiskDomain.RESILIENCE,
        cwe="CWE-693",
        observation=obs,
        technical_evidence=ev,
        security_impact=impact,
        business_impact="Unplanned perimeter downtime, configuration loss, or unencrypted backup credential disclosure.",
        recommendation=rec,
        remediation_priority="P2 - Scheduled" if severity in (Severity.HIGH, Severity.MEDIUM) else "P3 - Backlog",
        manual_verification_required=manual,
    )


def analyze_ha_backup(norm: NormalizedFirewallConfig) -> tuple[list[Finding], RecoveryReadinessReport]:
    """Non-disruptive read-only assessment of HA redundancy, backups & Recovery Readiness (M34)."""
    findings: list[Finding] = []
    hb = norm.ha_backup

    # HA-001: Standalone SPOF in production
    if hb.ha_enabled is False and norm.asset.environment.lower() == "production" and norm.asset.criticality.lower() in ("critical", "high"):
        findings.append(_mk(
            norm, "HA-001", "Single Point of Failure — High Availability Disabled", Severity.MEDIUM,
            "ha_disabled",
            "Production critical/high firewall is running standalone with HA disabled.",
            f"ha_enabled=False, env={norm.asset.environment}, criticality={norm.asset.criticality}",
            "Hardware or firmware failure causes full perimeter outage.",
            "Deploy redundant Active/Passive (or Active/Active) HA cluster with monitored failover interfaces.",
        ))
    elif hb.ha_enabled is True:
        if hb.ha_encrypted is False:
            findings.append(_mk(
                norm, "HA-002", "HA Synchronization Traffic Unencrypted", Severity.MEDIUM,
                "ha_unencrypted",
                "High-availability sync/heartbeat encryption is disabled.",
                "ha_encrypted=False",
                "Session state and configuration sync data may be exposed on the HA link.",
                "Enable encryption and authentication on HA synchronization and heartbeat links.",
            ))
        if hb.session_sync_enabled is False:
            findings.append(_mk(
                norm, "HA-003", "HA Session Pickup / State Sync Disabled", Severity.LOW,
                "ha_no_session_sync",
                "Active sessions are not synchronized across HA peers.",
                "session_sync_enabled=False",
                "Failover abruptly drops existing TCP/VPN connections.",
                "Enable session pickup/state synchronization where supported.",
            ))
        if hb.failover_monitoring_enabled is False:
            findings.append(_mk(
                norm, "HA-004", "HA Interface Failover Monitoring Not Configured", Severity.MEDIUM,
                "ha_no_monitor",
                "HA cluster lacks monitored uplink/data interfaces to trigger automatic failover.",
                "failover_monitoring_enabled=False",
                "Black-hole routing if an upstream link drops while the appliance stays powered on.",
                "Configure interface/link-state failover monitoring on critical WAN/LAN links.",
            ))
        if len(hb.heartbeat_interfaces) == 1:
            findings.append(_mk(
                norm, "HA-005", "Single HA Heartbeat Link (Split-Brain Risk)", Severity.LOW,
                "ha_single_hb",
                f"Only one heartbeat interface ({hb.heartbeat_interfaces[0]}) is configured.",
                f"heartbeat_interfaces={hb.heartbeat_interfaces}",
                "Loss of a single cable can trigger dual-active split-brain condition.",
                "Configure redundant dedicated heartbeat interfaces across separate physical links.",
            ))
        if hb.override_preempt_enabled is True:
            findings.append(_mk(
                norm, "HA-006", "HA Override/Preemption Enabled", Severity.INFORMATIONAL,
                "ha_override",
                "HA override/preemption is enabled; recovering primary immediately reclaims active role.",
                "override_preempt_enabled=True",
                "Can cause flapping or unexpected failover bounce after unstable link recovery.",
                "Disable override unless explicitly required by active-primary operational policy.",
            ))

    # BAK-001..003: Backup security
    if hb.backup_encrypted is False:
        findings.append(_mk(
            norm, "BAK-001", "Unencrypted Configuration Backups Configured", Severity.HIGH,
            "backup_unencrypted",
            "Automated/configured firewall backups are stored without encryption.",
            f"backup_encrypted=False, protocol={hb.backup_protocol}",
            "Firewall configs contain password hashes, topology, VPN metadata, and sensitive policies.",
            "Enable strong password/KMS encryption on all configuration backups and restrict repository access.",
        ))
    if hb.backup_protocol and hb.backup_protocol.lower() in ("ftp", "tftp", "http"):
        findings.append(_mk(
            norm, "BAK-002", f"Insecure Plaintext Backup Transfer Protocol ({hb.backup_protocol.upper()})", Severity.HIGH,
            "backup_plaintext_proto",
            f"Configuration backups use cleartext protocol '{hb.backup_protocol}'.",
            f"backup_protocol={hb.backup_protocol}",
            "Backup content and transfer credentials are exposed on the wire.",
            "Switch backup transfer to SFTP, SCP, or authenticated HTTPS.",
        ))
    if hb.backup_configured is None and hb.config_autosave_enabled is None:
        findings.append(_mk(
            norm, "BAK-003", "Configuration Backup & Recovery Posture Requires Manual Verification", Severity.INFORMATIONAL,
            "backup_manual",
            "Backup schedule, encryption, access control, and DR recovery documentation are not verifiable from this export alone.",
            "backup_configured=None, recovery_doc_available=None",
            "Unverified backups frequently fail when restoration is urgently required.",
            "Confirm automated encrypted off-box backups, restore test logs, and access control manually. Note: failover testing requires separate authorization.",
            manual=True,
        ))

    if hb.backup_integrity_verified is False:
        findings.append(_mk(
            norm, "BAK-004", "Backup Integrity Verification Not Confirmed", Severity.MEDIUM,
            "backup_integrity",
            "No checksum/integrity verification is confirmed for stored configuration backups.",
            "backup_integrity_verified=False",
            "Corrupted or tampered backups may go undetected until a disaster recovery event.",
            "Store SHA-256 checksums alongside encrypted backups and perform periodic restore drills.",
            manual=True,
        ))
    if hb.ha_peer_consistent is False:
        findings.append(_mk(
            norm, "HA-007", "HA Peer Configuration/Firmware Inconsistency", Severity.HIGH,
            "ha_peer_inconsistent",
            "HA cluster peers appear inconsistent in firmware or configuration synchronization.",
            f"ha_peer_consistent=False, sync_status={hb.sync_status}",
            "Failover to an out-of-sync peer can silently drop security policies or cause outage.",
            "Reconcile firmware/config sync across cluster peers immediately.",
        ))

    # Build M34 Recovery Readiness Report (explicitly notes config != tested failover/restore!)
    gaps = [f.title for f in findings]
    deduct = sum(22 if f.severity == Severity.HIGH else (12 if f.severity == Severity.MEDIUM else 4) for f in findings)
    score = round(max(0.0, 100.0 - deduct), 1)
    rating = "High" if score >= 80 else ("Moderate" if score >= 55 else "Low")
    rec_report = RecoveryReadinessReport(
        readiness_rating=rating,
        score=score,
        ha_status="enabled" if hb.ha_enabled else ("standalone" if hb.ha_enabled is False else "unknown"),
        backup_status="configured" if hb.backup_configured else ("unverified" if hb.backup_configured is None else "missing"),
        key_gaps=gaps,
    )
    return findings, rec_report
