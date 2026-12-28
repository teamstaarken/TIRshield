"""Intelligent Assessment Orchestrator (M14, §4.7, 10-step Workflow).

Coordinates:
- Scope & safety enforcement
- Asset classification & device profile resolution
- Safe protocol checks (M8) & auth posture checks (M9)
- Offline config-export audits
- Declarative device profile checks (M3–M7, §4.2)
- Firmware CVE/KEV/EPSS/EOL intelligence correlation (M10)
- Hardening baselines (M12)
- Segmentation & inter-VLAN analysis (M11)
- Contextual risk scoring & attack path correlation (M13)
- Resumable checkpoints, skipped-check telemetry, snapshots, and hash-chained audit logs
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from tirinfra.analysis.attack_paths import analyze_attack_paths
from tirinfra.analysis.baselines import evaluate_baselines, load_baselines
from tirinfra.analysis.remediation import compute_target_date
from tirinfra.analysis.risk import score_asset, score_finding
from tirinfra.analysis.segmentation import SegmentationAnalysis, analyze_segmentation
from tirinfra.classification.classifier import classify_asset
from tirinfra.configs.parsers import audit_config_file
from tirinfra.core.audit import AuditLogger
from tirinfra.core.config import RuntimePaths
from tirinfra.core.db import Database
from tirinfra.core.enums import (
    CheckpointStatus,
    DeviceCategory,
    ExecutionProfile,
    Severity,
    SkipReason,
)
from tirinfra.core.models import (
    AssetRecord,
    AttackPath,
    CheckExecutionRecord,
    FindingRecord,
    ObservedFlow,
    SegmentationPolicyRule,
    utc_iso,
)
from tirinfra.core.scope import ScopeValidationResult
from tirinfra.core.security import sha256_text
from tirinfra.core.vault import CredentialVault
from tirinfra.engine.checkpoint import CheckpointManager
from tirinfra.engine.safety import SafetyController
from tirinfra.importers.segmentation_policy import default_segmentation_policy
from tirinfra.intel.matcher import match_vulnerabilities
from tirinfra.intel.store import IntelStore
from tirinfra.plugins.loader import PluginCatalog, evaluate_profile_check
from tirinfra.protocols.adapters import run_protocol_assessments
from tirinfra.protocols.auth_checks import assess_auth_posture


@dataclass
class AssessmentSummary:
    engagement_id: str
    run_id: str
    profile: ExecutionProfile
    assets_total: int = 0
    assets_assessed: int = 0
    assets_skipped: int = 0
    findings_total: int = 0
    regressed_findings: int = 0
    skipped_checks: list[dict[str, str]] = field(default_factory=list)
    segmentation: SegmentationAnalysis | None = None
    attack_paths: list[AttackPath] = field(default_factory=list)
    snapshot_id: str = ""
    aborted: bool = False
    by_severity: dict[str, int] = field(default_factory=dict)


def run_assessment(
    db: Database,
    paths: RuntimePaths,
    engagement_id: str,
    *,
    profile: ExecutionProfile = ExecutionProfile.PASSIVE,
    scope_result: ScopeValidationResult | None = None,
    device_type_filter: str | None = None,
    config_exports_map: dict[str, Path] | None = None,
    flows: list[ObservedFlow] | None = None,
    policy_rules: list[SegmentationPolicyRule] | None = None,
    vault: CredentialVault | None = None,
    run_id: str | None = None,
    resume: bool = False,
    snapshot_label: str = "assessment",
) -> AssessmentSummary:
    """Execute the full intelligent, resumable, safe-by-default assessment workflow."""
    rid = run_id or f"RUN-{sha256_text(f'{engagement_id}|{utc_iso()}')[:8].upper()}"
    audit = AuditLogger(db)
    audit.record(
        "assessment.start",
        engagement_id=engagement_id,
        decision="ok",
        details={"run_id": rid, "profile": profile.value, "resume": resume},
    )

    safety = SafetyController(
        scope_result=scope_result,
        profile=profile,
        kill_switch_paths=[paths.kill_switch_file(), paths.kill_switch_file(engagement_id)],
        host_error_threshold=scope_result.scope.limits.host_error_threshold if scope_result and scope_result.scope else 3,
    )
    checkpoints = CheckpointManager(db, rid, engagement_id)
    catalog = PluginCatalog()
    baselines = load_baselines()
    intel = IntelStore(paths, db)
    summary = AssessmentSummary(engagement_id=engagement_id, run_id=rid, profile=profile)

    assets = db.list_assets(engagement_id, device_category=device_type_filter)
    summary.assets_total = len(assets)
    all_findings: list[FindingRecord] = []
    updated_assets: list[AssetRecord] = []

    for asset in assets:
        if safety.kill_switch_active():
            summary.aborted = True
            audit.record("assessment.abort", engagement_id=engagement_id, decision="kill_switch")
            break

        item_key = f"asset:{asset.asset_id}"
        if resume and checkpoints.is_done(item_key):
            continue

        asset = classify_asset(asset)
        plugin = catalog.get(asset.profile_id) if asset.profile_id else None
        passive_only = bool(plugin.passive_only) if plugin else False

        decision = safety.evaluate_check(
            asset,
            check_id="ASSET-ASSESS",
            min_profile=ExecutionProfile.PASSIVE,
            active_network_probe=False,
            passive_only_profile=passive_only,
        )
        if not decision.allowed:
            summary.assets_skipped += 1
            reason_str = decision.skip_reason.value if decision.skip_reason else "skipped"
            summary.skipped_checks.append({"asset": asset.ip, "check_id": "ASSET-ASSESS", "reason": reason_str, "detail": decision.reason})
            db.log_check_execution(
                CheckExecutionRecord(
                    engagement_id=engagement_id,
                    run_id=rid,
                    asset_id=asset.asset_id,
                    ip=asset.ip,
                    check_id="ASSET-ASSESS",
                    category="orchestration",
                    profile=profile,
                    outcome="skipped",
                    skip_reason=decision.skip_reason,
                    detail=decision.reason,
                )
            )
            checkpoints.mark(item_key, CheckpointStatus.SKIPPED, decision.reason)
            updated_assets.append(asset)
            continue

        asset_findings: list[FindingRecord] = []

        # 1. Protocol assessment (M8 - metadata/passive safe)
        asset_findings.extend(run_protocol_assessments(asset))

        # 2. Auth posture assessment (M9 - metadata + single-attempt guard)
        asset_findings.extend(assess_auth_posture(asset, vault=vault))

        # 3. Offline config-export audit (zero production packets)
        if config_exports_map:
            cfg_path = config_exports_map.get(asset.ip) or config_exports_map.get(asset.hostname) or config_exports_map.get(asset.asset_id)
            if cfg_path and cfg_path.exists():
                asset_findings.extend(audit_config_file(asset, cfg_path))

        # 4. Device-specific profile plugin checks (M3–M7, §4.2)
        if plugin:
            for check in plugin.checks:
                chk_dec = safety.evaluate_check(
                    asset,
                    check_id=check.check_id,
                    min_profile=check.min_profile,
                    requires_auth=check.requires_auth,
                    requires_approval=check.requires_approval,
                    risk_level=check.risk_level,
                    active_network_probe=False,
                    passive_only_profile=plugin.passive_only,
                    auth_available=bool(vault and vault.list_refs()),
                )
                if not chk_dec.allowed:
                    summary.skipped_checks.append(
                        {
                            "asset": asset.ip,
                            "check_id": check.check_id,
                            "reason": chk_dec.skip_reason.value if chk_dec.skip_reason else "skipped",
                            "detail": chk_dec.reason,
                        }
                    )
                    db.log_check_execution(
                        CheckExecutionRecord(
                            engagement_id=engagement_id,
                            run_id=rid,
                            asset_id=asset.asset_id,
                            ip=asset.ip,
                            check_id=check.check_id,
                            category=f"profile:{plugin.profile_id}",
                            profile=profile,
                            risk_level=check.risk_level,
                            expected_impact=check.expected_impact,
                            outcome="skipped",
                            skip_reason=chk_dec.skip_reason,
                            detail=chk_dec.reason,
                        )
                    )
                    continue
                found = evaluate_profile_check(asset, plugin, check)
                if found:
                    asset_findings.append(found)
        else:
            # Record skipped profile note transparently
            summary.skipped_checks.append(
                {
                    "asset": asset.ip,
                    "check_id": "PROFILE-RESOLVE",
                    "reason": SkipReason.UNSUPPORTED_PROFILE.value,
                    "detail": f"No specific profile bound (category={asset.device_category.value}, confidence={asset.classification_confidence}).",
                }
            )

        # OT safety notice when passive-only protection is active
        if asset.ot_protected or asset.device_category == DeviceCategory.OT_ICS:
            summary.skipped_checks.append(
                {
                    "asset": asset.ip,
                    "check_id": "ACTIVE-PROBES",
                    "reason": SkipReason.OT_PROTECTED.value,
                    "detail": "Active probing strictly suppressed on OT/ICS/BMS/Medical asset.",
                }
            )

        # 5. Firmware & CVE/KEV/EPSS/EOL intelligence matching (M10)
        asset_findings.extend(match_vulnerabilities(asset, intel))

        # 6. Security hardening baseline evaluation (M12)
        asset_findings.extend(evaluate_baselines(asset, baselines))

        # Deduplicate per asset by rule_id + port + cve_id, score contextually, persist
        deduped: dict[str, FindingRecord] = {}
        for f in asset_findings:
            key = f"{f.rule_id}|{f.port or ''}|{f.cve_id}"
            if key not in deduped:
                scored = score_finding(f, asset)
                if not scored.target_date:
                    scored = scored.model_copy(update={"target_date": compute_target_date(scored.severity)})
                if not scored.owner and asset.business_owner:
                    scored = scored.model_copy(update={"owner": asset.business_owner})
                deduped[key] = scored

        stored_asset_findings: list[FindingRecord] = []
        for f in deduped.values():
            stored, regressed = db.upsert_finding(f)
            if regressed:
                summary.regressed_findings += 1
            stored_asset_findings.append(stored)
            all_findings.append(stored)

        assessed_asset = score_asset(asset, stored_asset_findings).model_copy(
            update={"last_assessment_date": utc_iso()}
        )
        db.upsert_asset(assessed_asset)
        updated_assets.append(assessed_asset)
        summary.assets_assessed += 1

        db.log_check_execution(
            CheckExecutionRecord(
                engagement_id=engagement_id,
                run_id=rid,
                asset_id=asset.asset_id,
                ip=asset.ip,
                check_id="ASSET-ASSESS",
                category="orchestration",
                profile=profile,
                outcome="completed",
                detail=f"{len(stored_asset_findings)} finding(s) recorded.",
            )
        )
        checkpoints.mark(item_key, CheckpointStatus.COMPLETED, f"{len(stored_asset_findings)} findings")

    # 7. Network Segmentation & Exposure Analysis (M11)
    effective_flows = flows if flows is not None else db.list_flows(engagement_id)
    if flows is not None:
        db.replace_flows(engagement_id, flows)
    rules = policy_rules if policy_rules is not None else default_segmentation_policy()
    seg = analyze_segmentation(db.list_assets(engagement_id), effective_flows, rules)
    db.replace_segmentation_violations(engagement_id, seg.violations)
    summary.segmentation = seg

    # 8. Risk & Attack Path Correlation (M13)
    full_assets = db.list_assets(engagement_id)
    full_findings = db.list_findings(engagement_id)
    ap_list = analyze_attack_paths(full_assets, full_findings, seg.violations)
    db.replace_attack_paths(engagement_id, ap_list)
    summary.attack_paths = ap_list

    # 9. Save temporal snapshot for drift / retest comparison (M16)
    snap_id = f"SNAP-{sha256_text(f'{engagement_id}|{rid}|{utc_iso()}')[:8].upper()}"
    db.save_snapshot(snap_id, engagement_id, f"{snapshot_label} ({rid})", full_assets, full_findings)
    summary.snapshot_id = snap_id

    sev_counts: dict[str, int] = {s.value: 0 for s in Severity}
    for f in full_findings:
        sev_counts[f.severity.value] = sev_counts.get(f.severity.value, 0) + 1
    summary.findings_total = len(full_findings)
    summary.by_severity = sev_counts

    audit.record(
        "assessment.complete",
        engagement_id=engagement_id,
        decision="aborted" if summary.aborted else "ok",
        details={
            "run_id": rid,
            "assets_assessed": summary.assets_assessed,
            "findings_total": summary.findings_total,
            "violations": len(seg.violations),
            "attack_paths": len(ap_list),
            "snapshot_id": snap_id,
        },
    )
    return summary
