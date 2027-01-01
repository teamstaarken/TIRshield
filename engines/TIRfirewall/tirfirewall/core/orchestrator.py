"""End-to-end assessment orchestrator & multi-asset error isolation (Modules M01, M05)."""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any

from tirfirewall.adapters.base import ConfigSource
from tirfirewall.adapters.registry import AdapterRegistry
from tirfirewall.core.config import AppConfig
from tirfirewall.core.constants import (
    AdapterSupportTier,
    AssessmentProfile,
    BaselineProfile,
    ControlStatus,
    Severity,
)
from tirfirewall.core.finding import (
    AssessmentSummary,
    AssetAssessmentResult,
    AttackPath,
    EvidenceRef,
    Finding,
    OptimizationRecommendation,
    RuleUsageAssessment,
    SegmentationScore,
    VpnExposureEntry,
)
from tirfirewall.core.models import NormalizedFirewallConfig
from tirfirewall.database.repository import TIRRepository
from tirfirewall.engagement.manager import EngagementManager
from tirfirewall.engines.admin.engine import analyze_admin_security
from tirfirewall.engines.attack_path.engine import analyze_attack_paths
from tirfirewall.engines.attack_surface.engine import compute_attack_surface
from tirfirewall.engines.baseline.engine import evaluate_baseline_profile
from tirfirewall.engines.cis.engine import evaluate_benchmarks
from tirfirewall.engines.cloud.engine import analyze_cloud_firewall
from tirfirewall.engines.firmware.versioning import assess_firmware
from tirfirewall.engines.ha_backup.engine import analyze_ha_backup
from tirfirewall.engines.hygiene.engine import analyze_hygiene
from tirfirewall.engines.logging.engine import analyze_logging
from tirfirewall.engines.nat.engine import analyze_nat_security
from tirfirewall.engines.policy_repo.engine import UnifiedPolicyRepository
from tirfirewall.engines.quality.engine import run_quality_gate
from tirfirewall.engines.readiness.defaults import evaluate_vendor_defaults
from tirfirewall.engines.readiness.engine import build_parser_coverage_and_readiness
from tirfirewall.engines.risk.engine import (
    compute_overall_risk,
    correlate_exposures,
    deduplicate_and_score_findings,
)
from tirfirewall.engines.rulebase.engine import analyze_rulebase
from tirfirewall.engines.segmentation.engine import analyze_segmentation
from tirfirewall.engines.vpn.engine import analyze_vpn_security
from tirfirewall.engines.vulnerability.engine import correlate_vulnerabilities
from tirfirewall.engines.waf.engine import analyze_waf
from tirfirewall.evidence.manager import EvidenceManager
from tirfirewall.intelligence.store import IntelligenceStore
from tirfirewall.security.audit import AuditLogger
from tirfirewall.security.redaction import redact_secrets
from tirfirewall.security.safe_io import (
    decode_text_safe,
    extract_archive_configs_safe,
    read_file_bytes_safe,
    sha256_bytes,
    sha256_text,
)
from tirfirewall.security.vault import ConfigVault


def _guess_format(filename: str, text: str) -> str:
    low = filename.lower()
    stripped = text.lstrip()
    if low.endswith(".xml") or stripped.startswith("<"):
        return "xml"
    if low.endswith(".json") or stripped.startswith("{"):
        return "json"
    if low.endswith((".yaml", ".yml")):
        return "yaml"
    if low.endswith(".rsc"):
        return "rsc"
    if low.endswith(".clish"):
        return "clish"
    return "cli"


class AssessmentOrchestrator:
    """Runs the complete offline-first TIRfirewall assessment pipeline."""

    def __init__(
        self,
        config: AppConfig,
        repo: TIRRepository,
        audit: AuditLogger,
        intel_store: IntelligenceStore,
        vault: ConfigVault,
        evidence_mgr: EvidenceManager,
        registry: AdapterRegistry | None = None,
    ) -> None:
        self.config = config
        self.repo = repo
        self.audit = audit
        self.intel = intel_store
        self.vault = vault
        self.evidence = evidence_mgr
        self.registry = registry or AdapterRegistry()
        self.engagements = EngagementManager(repo, audit)

    def ingest_file(
        self,
        file_path: Path,
        engagement_id: str,
        asset_id: str | None = None,
        environment: str = "production",
        criticality: str = "high",
    ) -> tuple[ConfigSource, bytes]:
        """Safely read, hash, extract (if archive), and redact an untrusted config file."""
        raw_bytes = read_file_bytes_safe(file_path, self.config.limits)
        chosen_name = file_path.name
        if file_path.suffix.lower() in (".zip", ".tgz", ".tar", ".gz", ".bz2", ".xz"):
            members = extract_archive_configs_safe(raw_bytes, file_path.name, self.config.limits)
            if not members:
                raise ValueError(f"No supported configuration files found inside archive '{file_path.name}'.")
            chosen_name, raw_bytes = max(members, key=lambda pair: len(pair[1]))
        raw_sha = sha256_bytes(raw_bytes)
        text = decode_text_safe(raw_bytes, self.config.limits)
        red = redact_secrets(text, extract_indicators=True)
        red_sha = sha256_text(red.redacted_text)
        source = ConfigSource(
            filename=chosen_name,
            raw_sha256=raw_sha,
            redacted_sha256=red_sha,
            redacted_text=red.redacted_text,
            format_hint=_guess_format(chosen_name, red.redacted_text),
            secrets_redacted_count=red.total_redacted,
            redaction_categories=red.categories,
            secret_indicators=red.indicators,
            asset_id=asset_id,
            environment=environment,
            criticality=criticality,
        )
        return source, raw_bytes

    def assess_file(
        self,
        file_path: Path,
        engagement_id: str = "DEFAULT",
        vendor_override: str | None = None,
        asset_id: str | None = None,
        environment: str = "production",
        criticality: str = "high",
        client_name: str = "Default Client",
        persist: bool = True,
        benchmarks_dir: Path | None = None,
        baseline_profile: BaselineProfile | None = None,
        actor: str = "analyst",
    ) -> tuple[AssetAssessmentResult, NormalizedFirewallConfig]:
        """Ingest, detect, parse, normalize, assess, score, correlate, and persist one asset."""
        self.engagements.ensure_default(engagement_id, client_name=client_name)
        source, raw_bytes = self.ingest_file(
            file_path, engagement_id, asset_id=asset_id, environment=environment, criticality=criticality
        )

        if vendor_override:
            adapter = self.registry.get(vendor_override)
            detect_conf = 1.0
        else:
            adapter, detect_conf = self.registry.detect(source)

        parse_res = adapter.parse_and_normalize(source)
        if parse_res.normalized is None:
            raise ValueError(f"Parsing failed for '{file_path.name}': {'; '.join(parse_res.errors)}")
        norm = parse_res.normalized

        # Store raw unredacted config strictly in vault
        vault_path_str: str | None = None
        vault_enc = False
        if persist:
            vp, _, vault_enc = self.vault.store(engagement_id, norm.asset.asset_id, source.filename, raw_bytes)
            vault_path_str = str(vp)
            self.repo.upsert_asset(engagement_id, norm, vault_path=vault_path_str, vault_encrypted=vault_enc)

        is_stub = adapter.capabilities.support_tier == AdapterSupportTier.CATALOG_STUB
        assessment_id = f"ASM-{uuid.uuid4().hex[:8].upper()}"

        # M25 Configuration Readiness & Parser Coverage Report (Gap 1)
        parser_cov, readiness_rep = build_parser_coverage_and_readiness(
            norm, raw_parsed=parse_res.raw_parsed, adapter_is_stub=is_stub
        )

        # Run common assessment engines on normalized model
        raw_findings: list[Finding] = []
        opts: list[OptimizationRecommendation] = []
        usages: list[RuleUsageAssessment] = []
        mermaid = ""
        svg = ""
        attack_paths: list[AttackPath] = []
        vpn_matrix: list[VpnExposureEntry] = []
        seg_score: SegmentationScore | None = None
        recovery_rep = None
        attack_surface: dict[str, Any] = {}
        hygiene_summary: dict[str, Any] = {}
        if not is_stub:
            if norm.asset.assessment_profile == AssessmentProfile.WAF:
                raw_findings.extend(analyze_waf(norm))
                raw_findings.extend(analyze_admin_security(norm))
                raw_findings.extend(analyze_logging(norm))
                ha_f, recovery_rep = analyze_ha_backup(norm)
                raw_findings.extend(ha_f)
            else:
                rb_f, opts, usages = analyze_rulebase(norm)
                raw_findings.extend(rb_f)
                raw_findings.extend(analyze_nat_security(norm))  # M26 Dedicated NAT Engine
                raw_findings.extend(analyze_admin_security(norm))  # M08 / M27 Identity
                vpn_f, vpn_matrix = analyze_vpn_security(norm)  # M09 + Exposure Matrix
                raw_findings.extend(vpn_f)
                seg_f, mermaid, svg, seg_score = analyze_segmentation(norm)  # M10 + Score
                raw_findings.extend(seg_f)
                raw_findings.extend(analyze_logging(norm))  # M11 Operational & Scoped CERT-In
                ha_f, recovery_rep = analyze_ha_backup(norm)  # M14 / M34 Recovery Readiness
                raw_findings.extend(ha_f)
                if norm.cloud is not None:
                    raw_findings.extend(analyze_cloud_firewall(norm))
                attack_paths = analyze_attack_paths(
                    norm,
                    max_depth=self.config.limits.max_attack_path_depth,
                    max_paths=self.config.limits.max_attack_paths,
                )
                attack_surface = compute_attack_surface(norm)  # M28
                hygiene_summary = analyze_hygiene(norm)["summary"]

            # M56 Default Configuration Intelligence (implicit vendor defaults)
            _, def_findings = evaluate_vendor_defaults(norm)
            raw_findings.extend(def_findings)

            # Vendor-specific adapter supplement checks
            raw_findings.extend(adapter.run_security_checks(norm))

        # Firmware lifecycle & CVE intelligence correlation (always runs if version detected)
        lc_recs = self.intel.get_lifecycle_for_vendor(norm.asset.vendor)
        fw_assess = assess_firmware(norm, lc_recs)
        vulns, vuln_findings = correlate_vulnerabilities(norm, self.intel)
        raw_findings.extend(vuln_findings)

        # Adapter finding annotation hook
        raw_findings = adapter.validate_findings(raw_findings)

        # Risk scoring, deduplication & FW-NNN assignment
        findings = deduplicate_and_score_findings(raw_findings, norm)

        # Evidence linkage (redacted excerpt hashed & stored per finding for traceability)
        if persist:
            for f in findings:
                if f.technical_evidence:
                    ev = self.evidence.add_text_evidence(
                        engagement_id=engagement_id,
                        title=f"{f.finding_id} ({f.check_id}) evidence — {norm.asset.hostname}",
                        evidence_type="config_excerpt",
                        source=source.filename,
                        content=f.technical_evidence,
                        asset_id=norm.asset.asset_id,
                        finding_fingerprint=f.fingerprint,
                        collected_by=actor,
                    )
                    f.evidence_refs.append(EvidenceRef(
                        evidence_id=ev["evidence_id"],
                        evidence_type="config_excerpt",
                        title=f.title,
                        sha256=ev["sha256"],
                        source=source.filename,
                        excerpt=f.technical_evidence[:500],
                    ))

        # Correlated attack exposures (do NOT inflate finding count!)
        correlated = correlate_exposures(findings, norm)

        # CIS-aligned benchmark evaluation + Coverage Matrix (Gap 5)
        controls, cis_pct, bench_cov = evaluate_benchmarks(
            norm, findings, benchmarks_dir=benchmarks_dir, adapter_is_stub=is_stub
        )

        # M30 Security Baseline comparison
        eff_baseline = baseline_profile or (
            BaselineProfile.WAF if norm.asset.assessment_profile == AssessmentProfile.WAF else (
                BaselineProfile.CLOUD_PERIMETER if norm.asset.assessment_profile == AssessmentProfile.CLOUD_FIREWALL else BaselineProfile.ENTERPRISE_PERIMETER
            )
        )
        baseline_comp = evaluate_baseline_profile(eff_baseline, findings)

        # Summary computation
        rating, score = compute_overall_risk(findings)
        sev_counts = {s: 0 for s in Severity}
        for f in findings:
            sev_counts[f.severity] += 1
        ctrl_counts = {st: 0 for st in ControlStatus}
        for c in controls:
            ctrl_counts[c.status] += 1

        summary = AssessmentSummary(
            total_findings=len(findings),
            critical=sev_counts[Severity.CRITICAL],
            high=sev_counts[Severity.HIGH],
            medium=sev_counts[Severity.MEDIUM],
            low=sev_counts[Severity.LOW],
            informational=sev_counts[Severity.INFORMATIONAL],
            correlated_exposure_count=len(correlated),
            controls_pass=ctrl_counts[ControlStatus.PASS],
            controls_fail=ctrl_counts[ControlStatus.FAIL],
            controls_partial=ctrl_counts[ControlStatus.PARTIAL],
            controls_not_applicable=ctrl_counts[ControlStatus.NOT_APPLICABLE],
            controls_not_assessed=ctrl_counts[ControlStatus.NOT_ASSESSED],
            controls_manual_review=ctrl_counts[ControlStatus.MANUAL_REVIEW],
            cis_compliance_percent=cis_pct,
            overall_risk_rating=rating,
            overall_risk_score=score,
            rules_analyzed=len(norm.rules),
            nat_rules_analyzed=len(norm.nat_rules),
            attack_paths_found=len(attack_paths),
            cves_confirmed=sum(1 for v in vulns if v.applicability.value == "Confirmed Affected"),
            cves_potential=sum(1 for v in vulns if v.applicability.value == "Potentially Affected"),
            secrets_redacted=source.secrets_redacted_count,
        )

        result = AssetAssessmentResult(
            assessment_id=assessment_id,
            engagement_id=engagement_id,
            asset_id=norm.asset.asset_id,
            vendor=norm.asset.vendor,
            platform=norm.asset.platform,
            model=norm.asset.model,
            hostname=norm.asset.hostname,
            firmware_version=norm.asset.firmware_version,
            management_ip=norm.asset.management_ip,
            assessment_profile=norm.asset.assessment_profile.value,
            adapter_tier=adapter.capabilities.support_tier.value,
            collection_method="config_upload",
            raw_sha256=source.raw_sha256,
            redacted_sha256=source.redacted_sha256,
            completeness_score=norm.completeness_score,
            parse_warnings=norm.parse_warnings,
            errors=parse_res.errors,
            summary=summary,
            findings=findings,
            correlated_exposures=correlated,
            controls=controls,
            optimizations=opts,
            rule_usage=usages,
            attack_paths=attack_paths,
            firmware_assessment=fw_assess,
            vulnerabilities=vulns,
            segmentation_mermaid=mermaid,
            segmentation_svg=svg,
            parser_coverage=parser_cov.model_dump(mode="json"),
            readiness_report=readiness_rep,
            benchmark_coverage=bench_cov,
            vpn_exposure_matrix=vpn_matrix,
            segmentation_score=seg_score,
            recovery_readiness=recovery_rep,
            attack_surface=attack_surface,
            hygiene_summary=hygiene_summary,
            baseline_comparison=baseline_comp,
            metadata={
                "adapter_id": adapter.adapter_id,
                "source_filename": source.filename,
                "detection_confidence": detect_conf,
                "manual_checklist": adapter.manual_checklist() if is_stub else [],
                "nat_policy_order": norm.asset.nat_policy_order.value,
                "redaction_categories": source.redaction_categories,
                "vault_encrypted": vault_enc,
                "duplicate_of_prior": self.repo.find_duplicate_assessment(engagement_id, source.raw_sha256) if persist else None,
            },
        )
        # M32 Report Quality Gate (Gap 15)
        result.quality_gate = run_quality_gate(result, adapter_is_stub=is_stub)

        if persist:
            self.repo.save_assessment(result, norm)
            # M36/M38: Automatically commit revision into unified policy repo & record drift event!
            pol_repo = UnifiedPolicyRepository(self.repo.conn, self.audit)
            pol_repo.commit_revision(engagement_id, norm, source_assessment_id=assessment_id, actor=actor)
            self.audit.log(
                action="assessment.completed",
                actor=actor,
                target=assessment_id,
                engagement_id=engagement_id,
                details={
                    "asset_id": norm.asset.asset_id,
                    "vendor": norm.asset.vendor,
                    "raw_sha256": source.raw_sha256,
                    "findings": summary.total_findings,
                    "secrets_redacted": source.secrets_redacted_count,
                },
            )
        return result, norm

    def assess_batch(
        self,
        file_paths: list[Path],
        engagement_id: str = "DEFAULT",
        vendor_override: str | None = None,
        client_name: str = "Default Client",
    ) -> tuple[list[AssetAssessmentResult], list[dict[str, Any]]]:
        """Assess multiple firewall configs with strict per-asset error isolation.

        One vendor's parse failure NEVER interrupts the assessment of other assets.
        """
        results: list[AssetAssessmentResult] = []
        failures: list[dict[str, Any]] = []
        for fp in file_paths:
            try:
                res, _ = self.assess_file(
                    fp,
                    engagement_id=engagement_id,
                    vendor_override=vendor_override,
                    client_name=client_name,
                )
                results.append(res)
            except Exception as exc:
                failures.append({"file": str(fp), "error": f"{type(exc).__name__}: {exc}"})
                self.audit.log(
                    action="assessment.asset_failed",
                    actor="system",
                    target=str(fp.name),
                    engagement_id=engagement_id,
                    details={"error": str(exc)},
                )
        return results, failures
