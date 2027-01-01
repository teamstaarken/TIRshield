"""Version-controlled CIS-aligned benchmark evaluator & compliance crosswalk engine (Module M07).

Important licensing guarantee:
Ships original Staarken Infosec CIS-aligned control definitions and crosswalks.
Licensed organizations can import authorized CIS Benchmark YAML packs seamlessly.
Unsupported or missing-evidence controls ALWAYS report `NOT ASSESSED` (never `PASS`).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from tirfirewall.core.constants import ControlStatus, Severity
from tirfirewall.core.finding import BenchmarkCoverageMatrix, ControlResult, Finding
from tirfirewall.core.models import NormalizedFirewallConfig
from tirfirewall.security.safe_io import parse_yaml_safe


def load_benchmarks(benchmarks_dir: Path | None = None, include_stig: bool = True) -> list[dict[str, Any]]:
    """Load all YAML benchmark packs from `benchmarks/cis/` (and optional `benchmarks/stig/`)."""
    root_bench = Path(__file__).resolve().parents[3] / "benchmarks"
    dirs = [benchmarks_dir] if benchmarks_dir is not None else [root_bench / "cis"]
    if benchmarks_dir is None and include_stig:
        dirs.append(root_bench / "stig")
    packs: list[dict[str, Any]] = []
    for d in dirs:
        if not d.exists():
            continue
        for path in sorted(d.glob("*.yaml")):
            raw = parse_yaml_safe(path.read_text(encoding="utf-8"))
            if isinstance(raw, dict) and "controls" in raw:
                packs.append(raw)
    return packs


def _match_vendor(pack_vendor: str, asset_vendor: str, asset_profile: str) -> bool:
    pv = pack_vendor.lower()
    av = asset_vendor.lower()
    if pv == "common":
        return asset_profile != "waf"
    if pv == "waf":
        return asset_profile == "waf"
    if pv == "pfsense" and "opnsense" in av:
        return True
    return pv in av or av in pv


def evaluate_benchmarks(
    norm: NormalizedFirewallConfig,
    findings: list[Finding],
    benchmarks_dir: Path | None = None,
    adapter_is_stub: bool = False,
) -> tuple[list[ControlResult], float | None, BenchmarkCoverageMatrix]:
    """Evaluate benchmark controls with concrete control-level PASS/FAIL evidence (M07/M58)."""
    packs = load_benchmarks(benchmarks_dir)
    findings_by_check: dict[str, list[Finding]] = {}
    for f in findings:
        findings_by_check.setdefault(f.check_id, []).append(f)
    failed_checks = set(findings_by_check)
    defaults_by_domain: dict[str, list[dict[str, Any]]] = {}
    for d in norm.vendor_extensions.get("default_config_intelligence", []):
        if isinstance(d, dict):
            defaults_by_domain.setdefault(str(d.get("domain", "general")), []).append(d)

    results: list[ControlResult] = []
    domain_breakdown: dict[str, dict[str, int]] = {}
    sec_to_domain = {
        "rules": "rulebase", "interfaces": "routing_segmentation", "zones": "routing_segmentation",
        "admin": "administrative_security", "vpn": "vpn_security", "logging": "logging_siem",
        "ha_backup": "ha_backup", "waf": "waf_protection", "cloud": "cloud_security", "firmware": "firmware",
    }

    for pack in packs:
        pvendor = str(pack.get("vendor", "common"))
        if not _match_vendor(pvendor, norm.asset.vendor, norm.asset.assessment_profile.value):
            continue
        bench_id = str(pack.get("benchmark_id", "TIR-CIS"))
        bench_ver = str(pack.get("version", "1.0.0"))
        for ctrl in pack.get("controls", []):
            cid = str(ctrl.get("id"))
            title = str(ctrl.get("title", cid))
            sev_str = str(ctrl.get("severity", "Medium"))
            try:
                sev = Severity(sev_str)
            except ValueError:
                sev = Severity.MEDIUM
            atype = str(ctrl.get("assessment_type", "automated"))
            trigger_checks = list(ctrl.get("fail_if_check_ids", []))
            req_section = ctrl.get("requires_section")
            dom = sec_to_domain.get(str(req_section or ""), str(req_section or "general"))
            cov = norm.parser_coverage
            incomplete_domain = (
                req_section in sec_to_domain
                and sec_to_domain[req_section] in cov.affected_security_domains
            )
            matched_findings: list[Finding] = []
            for tc in trigger_checks:
                matched_findings.extend(findings_by_check.get(tc, []))
            matched_finding_ids = sorted({mf.finding_id for mf in matched_findings if mf.finding_id})
            matched_ev_refs = sorted({er.evidence_id for mf in matched_findings for er in mf.evidence_refs if er.evidence_id})
            snapshot = _control_evidence_snapshot(norm, req_section, defaults_by_domain.get(dom, []))
            used_default = any(d.get("source") == "implicit_vendor_default" for d in defaults_by_domain.get(dom, []))

            # Honest NOT ASSESSED / MANUAL REVIEW logic (zero false compliance!)
            if atype == "manual":
                status = ControlStatus.MANUAL_REVIEW
                reason = "Manual analyst verification required per benchmark definition."
                ev_sum = ""
                basis = "manual_required"
            elif adapter_is_stub:
                status = ControlStatus.NOT_ASSESSED
                reason = f"Automated parser unavailable for {norm.asset.vendor}; control requires manual review."
                ev_sum = ""
                basis = "partial_parse"
            elif req_section and not _section_populated(norm, req_section):
                status = ControlStatus.NOT_ASSESSED
                reason = f"Required configuration section '{req_section}' not present in export."
                ev_sum = ""
                basis = "missing_section"
            elif incomplete_domain and not any(tc in failed_checks for tc in trigger_checks):
                status = ControlStatus.NOT_ASSESSED
                reason = (
                    f"Partial/unsupported parsing affected domain '{sec_to_domain[req_section]}' "
                    f"(unresolved refs={len(cov.unresolved_references)}, unsupported={len(cov.unsupported_sections)}); "
                    "cannot declare PASS without complete section coverage (S-07)."
                )
                ev_sum = ""
                basis = "partial_parse"
            elif any(tc in failed_checks for tc in trigger_checks):
                hit = sorted(tc for tc in trigger_checks if tc in failed_checks)
                status = ControlStatus.FAIL
                reason = f"Violated by detected finding(s): {', '.join(hit)}"
                ev_sum = f"FAIL evidence: check_ids={','.join(hit)}; findings={','.join(matched_finding_ids) or 'unscored'}; snapshot={_compact_snapshot(snapshot)}"
                basis = "includes_vendor_default" if any(tc.startswith("DEF-") for tc in hit) else "finding_correlation"
            elif trigger_checks:
                status = ControlStatus.PASS
                basis = "includes_vendor_default" if used_default else "explicit_config"
                reason = (
                    "No violating findings detected (note: one or more settings relied on documented vendor defaults)."
                    if used_default
                    else "No violating findings detected in assessed configuration section."
                )
                ev_sum = f"PASS evidence ({basis}): section={req_section or 'general'}; snapshot={_compact_snapshot(snapshot)}"
            else:
                status = ControlStatus.NOT_ASSESSED
                reason = "No automated rule mapping configured."
                ev_sum = ""
                basis = "manual_required"

            bk = domain_breakdown.setdefault(dom, {"pass": 0, "fail": 0, "not_assessed": 0, "manual_review": 0})
            if status == ControlStatus.PASS:
                bk["pass"] += 1
            elif status == ControlStatus.FAIL:
                bk["fail"] += 1
            elif status == ControlStatus.MANUAL_REVIEW:
                bk["manual_review"] += 1
            elif status == ControlStatus.NOT_ASSESSED:
                bk["not_assessed"] += 1

            results.append(ControlResult(
                control_id=cid,
                benchmark_id=bench_id,
                benchmark_version=bench_ver,
                vendor=pvendor,
                title=title,
                status=status,
                severity=sev,
                assessment_type=atype,
                evidence_summary=ev_sum,
                evidence_refs=matched_ev_refs,
                finding_ids=matched_finding_ids,
                evidence_snapshot=snapshot,
                evaluation_basis=basis,
                remediation=str(ctrl.get("remediation", "")),
                reason=reason,
                cert_in_refs=list(ctrl.get("cert_in", [])),
                iso27001_refs=list(ctrl.get("iso27001", [])),
                nist_csf_refs=list(ctrl.get("nist_csf", [])),
                nist_800_41_refs=list(ctrl.get("nist_800_41", [])),
                pci_dss_refs=list(ctrl.get("pci_dss", [])),
            ))

    # Compliance % strictly excludes NOT_APPLICABLE, NOT_ASSESSED, and MANUAL_REVIEW!
    passed = sum(1 for r in results if r.status == ControlStatus.PASS)
    failed = sum(1 for r in results if r.status == ControlStatus.FAIL)
    partial = sum(1 for r in results if r.status == ControlStatus.PARTIAL)
    manual_cnt = sum(1 for r in results if r.status == ControlStatus.MANUAL_REVIEW)
    not_ass = sum(1 for r in results if r.status == ControlStatus.NOT_ASSESSED)
    applicable = len([r for r in results if r.status != ControlStatus.NOT_APPLICABLE])
    evaluated = passed + failed + partial
    pct = round(((passed + 0.5 * partial) / evaluated) * 100.0, 1) if evaluated > 0 else None
    eval_cov_pct = round((evaluated / applicable) * 100.0, 1) if applicable > 0 else 0.0
    warning: str | None = None
    if pct is not None and eval_cov_pct < 70.0:
        warning = (
            f"Only {eval_cov_pct:.1f}% of applicable controls ({evaluated}/{applicable}) were automatically evaluated. "
            f"Do NOT interpret {pct:.1f}% compliance on evaluated controls as full benchmark compliance."
        )
    cov_matrix = BenchmarkCoverageMatrix(
        applicable_controls=applicable,
        evaluated_controls=evaluated,
        automated_controls=sum(1 for r in results if r.assessment_type == "automated"),
        partial_controls=sum(1 for r in results if r.assessment_type == "hybrid"),
        manual_controls=manual_cnt,
        unsupported_controls=not_ass,
        evaluation_coverage_percent=eval_cov_pct,
        compliance_percent_of_evaluated=pct,
        domain_breakdown=domain_breakdown,
        warning=warning,
    )
    return results, pct, cov_matrix


def _control_evidence_snapshot(
    norm: NormalizedFirewallConfig,
    section: str | None,
    domain_defaults: list[dict[str, Any]],
) -> dict[str, Any]:
    """Capture concrete, redacted, non-secret attributes proving PASS or FAIL (M58)."""
    snap: dict[str, Any] = {}
    if section == "rules":
        snap = {
            "total_rules": len(norm.rules),
            "enabled_rules": sum(1 for r in norm.rules if r.enabled),
            "logged_rules": sum(1 for r in norm.rules if r.enabled and r.logging_enabled is True),
        }
    elif section == "interfaces":
        snap = {
            "interface_count": len(norm.interfaces),
            "wan_interfaces": [i.name for i in norm.interfaces if (i.role or "").lower() == "wan"],
        }
    elif section == "admin":
        snap = {
            "account_count": len(norm.admin.accounts),
            "insecure_services": list(norm.admin.insecure_services_enabled),
            "idle_timeout_minutes": norm.admin.idle_timeout_minutes,
            "password_complexity": norm.admin.password_complexity,
            "login_banner_configured": norm.admin.login_banner_configured,
        }
    elif section == "vpn":
        snap = {
            "tunnel_count": len(norm.vpn_tunnels),
            "ike_versions": sorted({v.ike_version or "unknown" for v in norm.vpn_tunnels}),
        }
    elif section == "logging":
        snap = {
            "siem_destinations": list(norm.logging.siem_destinations),
            "siem_transport": list(norm.logging.siem_transport),
            "ntp_configured": norm.logging.ntp_configured,
            "siem_delivery_verified": norm.logging.siem_delivery_verified,
        }
    elif section == "ha_backup":
        snap = {
            "ha_enabled": norm.ha_backup.ha_enabled,
            "ha_encrypted": norm.ha_backup.ha_encrypted,
            "backup_configured": norm.ha_backup.backup_configured,
        }
    elif section == "firmware":
        snap = {"firmware_version": norm.asset.firmware_version, "platform": norm.asset.platform}
    if domain_defaults:
        snap["defaults_evaluated"] = [
            f"{d.get('setting')}={d.get('source')}" for d in domain_defaults[:6]
        ]
    return snap


def _compact_snapshot(snap: dict[str, Any]) -> str:
    return ", ".join(f"{k}={v}" for k, v in snap.items() if v is not None)


def _section_populated(norm: NormalizedFirewallConfig, section: str) -> bool:
    return {
        "rules": bool(norm.rules),
        "interfaces": bool(norm.interfaces),
        "zones": bool(norm.zones),
        "admin": bool(
            norm.admin.accounts
            or norm.admin.insecure_services_enabled
            or norm.admin.idle_timeout_minutes is not None
            or norm.admin.https_enabled is not None
        ),
        "vpn": bool(norm.vpn_tunnels),
        "logging": bool(
            norm.logging.siem_destinations
            or norm.logging.log_forwarding_enabled is not None
            or norm.logging.ntp_configured is not None
        ),
        "ha_backup": bool(norm.ha_backup.ha_enabled is not None or norm.ha_backup.backup_configured is not None),
        "waf": bool(norm.waf and (norm.waf.policies or norm.waf.virtual_servers)),
        "cloud": bool(norm.cloud is not None),
        "firmware": bool(norm.asset.firmware_version),
    }.get(section, True)
