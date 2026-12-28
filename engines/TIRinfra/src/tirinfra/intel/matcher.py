"""Firmware, CVE, CPE, KEV, EPSS & EOL intelligence matcher (M10).

Strict rule: NEVER report a CVE as `confirmed` solely because a version string matches!
Always distinguish: confirmed | potential | version_indication | configuration_weakness | unverified_match.
"""

from __future__ import annotations

import re

from tirinfra.core.enums import ConfidenceTier, Severity, ValidationStatus
from tirinfra.core.models import (
    AssetRecord,
    ComplianceMapping,
    EvidenceItem,
    FindingRecord,
)
from tirinfra.core.security import sha256_text
from tirinfra.intel.store import IntelStore

_NUM_RE = re.compile(r"\d+")


def _tokenize_version(ver: str) -> tuple[int, ...]:
    nums = [int(n) for n in _NUM_RE.findall(ver)]
    return tuple(nums) if nums else ()


def is_version_below(current: str, threshold: str) -> bool | None:
    """Compare firmware versions conservatively; return None if unparseable."""
    cur_t = _tokenize_version(current)
    thr_t = _tokenize_version(threshold)
    if not cur_t or not thr_t:
        return None
    max_len = max(len(cur_t), len(thr_t))
    cur_p = cur_t + (0,) * (max_len - len(cur_t))
    thr_p = thr_t + (0,) * (max_len - len(thr_t))
    return cur_p < thr_p


def match_vulnerabilities(asset: AssetRecord, intel_store: IntelStore) -> list[FindingRecord]:
    """Match asset vendor/product/firmware against offline CVE/KEV/EPSS/EOL advisories."""
    findings: list[FindingRecord] = []
    if not asset.vendor and not asset.model and not asset.os_name:
        return findings

    vendor_text = f"{asset.vendor} {asset.model} {asset.os_name}".lower()
    fw = asset.firmware_version.strip()
    if not fw:
        # Look for version hints inside OS string or service banners
        for svc in asset.services:
            if svc.version:
                fw = svc.version
                break

    for cve in intel_store.load_cves():
        adv_vendor = str(cve.get("vendor", "")).lower()
        adv_product = str(cve.get("product", "")).lower()
        aliases = [str(x).lower() for x in cve.get("product_aliases", [])]
        product_tokens = [t for t in (adv_product, *aliases) if t]
        if adv_vendor not in vendor_text:
            continue
        if product_tokens and not any(
            tok in vendor_text or tok in asset.device_category.value for tok in product_tokens
        ):
            continue

        cve_id = str(cve["cve_id"])
        threshold = str(cve.get("affected_below", ""))
        below = is_version_below(fw, threshold) if fw and threshold else None

        if below is False:
            continue  # Known patched version
        if below is True:
            confidence = ConfidenceTier.VERSION_INDICATION
            validation = ValidationStatus.VERSION_MATCH
            evidence_summary = f"Firmware {fw} < advisory fixed version {threshold} (verify backports)"
        else:
            # No verifiable firmware version collected -> unverified vendor/product match
            confidence = ConfidenceTier.UNVERIFIED_MATCH
            validation = ValidationStatus.UNVERIFIED
            evidence_summary = f"Vendor/product matched {adv_vendor}/{adv_product}, firmware version unverified"

        sev_raw = str(cve.get("severity", "high")).lower()
        try:
            severity = Severity(sev_raw)
        except ValueError:
            severity = Severity.HIGH

        fid = f"FND-{sha256_text(f'{asset.engagement_id}|{asset.asset_id}|{cve_id}')[:8].upper()}"
        kev_flag = bool(cve.get("kev_listed", False))
        content = (
            f"cve={cve_id} cpe={cve.get('cpe', '')} detected_fw={fw or 'unknown'} "
            f"fixed_in={threshold} kev={kev_flag} epss={cve.get('epss_score')}"
        )
        note = (
            " NOTE: Version-based match is NOT automatically confirmed; verify vendor build, "
            "backported patches, and feature exposure manually."
        )
        findings.append(
            FindingRecord(
                finding_id=fid,
                engagement_id=asset.engagement_id,
                asset_id=asset.asset_id,
                ip=asset.ip,
                vendor=asset.vendor,
                model=asset.model,
                device_category=asset.device_category,
                rule_id=f"CVE-{cve_id}",
                cve_id=cve_id,
                title=f"{cve_id}: {cve.get('title', 'Firmware Vulnerability Advisory')}",
                category="vulnerability",
                severity=severity,
                cvss_score=float(cve["cvss_score"]) if cve.get("cvss_score") is not None else None,
                epss_score=float(cve["epss_score"]) if cve.get("epss_score") is not None else None,
                kev_listed=kev_flag,
                confidence_tier=confidence,
                validation_status=validation,
                business_impact=(
                    f"Known exploited vulnerability (CISA KEV). {cve.get('summary', '')}"
                    if kev_flag
                    else str(cve.get("summary", ""))
                ),
                description=str(cve.get("summary", "")) + note,
                reproduction=f"Verify exact firmware version on {asset.vendor} {asset.model} ({asset.ip}) against vendor advisory {cve_id}.",
                remediation=str(cve.get("remediation", "Upgrade to latest vendor-supported firmware.")),
                references=list(cve.get("references", [])),
                compliance=ComplianceMapping(
                    cis=["CIS-7.4"],
                    nist_csf=["ID.RA-01", "PR.IP-12"],
                    nist_800_53=["SI-2", "RA-5"],
                    iso_27001=["A.8.8"],
                    pci_dss=["6.3.3"],
                    cert_in=["CERT-In-Vuln-Mgmt"],
                ),
                evidence=[
                    EvidenceItem(
                        evidence_id=f"EVD-{sha256_text(content)[:8].upper()}",
                        finding_id=fid,
                        evidence_type="metadata",
                        summary=evidence_summary,
                        content=content,
                        sha256=sha256_text(content),
                    )
                ],
            )
        )

    # EOL / Unsupported firmware advisories
    for eol in intel_store.load_eol():
        if str(eol.get("vendor", "")).lower() not in vendor_text:
            continue
        prefix = str(eol.get("version_prefix", ""))
        if fw and prefix and fw.startswith(prefix):
            eol_vendor = str(eol.get("vendor", ""))
            rid = f"EOL-{sha256_text(f'{eol_vendor}|{prefix}')[:6].upper()}"
            fid = f"FND-{sha256_text(f'{asset.engagement_id}|{asset.asset_id}|{rid}')[:8].upper()}"
            content = f"firmware={fw} eol_date={eol.get('eol_date')} status={eol.get('status')}"
            findings.append(
                FindingRecord(
                    finding_id=fid,
                    engagement_id=asset.engagement_id,
                    asset_id=asset.asset_id,
                    ip=asset.ip,
                    vendor=asset.vendor,
                    model=asset.model,
                    device_category=asset.device_category,
                    rule_id=rid,
                    title=f"End-of-Life / Unsupported Firmware Detected ({eol.get('product', fw)})",
                    category="lifecycle",
                    severity=Severity.HIGH,
                    confidence_tier=ConfidenceTier.VERSION_INDICATION,
                    validation_status=ValidationStatus.VERSION_MATCH,
                    business_impact="Unsupported software no longer receives critical security patches.",
                    description=str(eol.get("advisory", "")),
                    remediation="Schedule hardware/firmware lifecycle replacement to a vendor-supported release.",
                    compliance=ComplianceMapping(cis=["CIS-2.2"], nist_800_53=["SA-22"], iso_27001=["A.8.8"]),
                    evidence=[
                        EvidenceItem(
                            evidence_id=f"EVD-{sha256_text(content)[:8].upper()}",
                            finding_id=fid,
                            evidence_type="metadata",
                            summary=f"Firmware matched EOL train {prefix} (EOL {eol.get('eol_date')})",
                            content=content,
                            sha256=sha256_text(content),
                        )
                    ],
                )
            )
    return findings
