"""M10: CVE, Patch & Lifecycle Intelligence Module (5-state Applicability, CVSS 4.0, KEV & EPSS)."""

from __future__ import annotations

from ..core.models import (
    EvidenceItem,
    Finding,
    ModuleExecutionResult,
    Severity,
    ValidationStatus,
)
from .base import AssessmentContext, BaseSecurityModule


class CVEAssessmentModule(BaseSecurityModule):
    module_id = "M10"
    module_key = "cve"
    module_name = "CVE, Patch & Version Lifecycle Assessment"
    test_description = (
        "Correlate version, edition, OS backports, extensions, and compensating controls into 5 vulnerability states "
        "alongside CVSS 3.1/4.0, CISA KEV, EPSS, and End-of-Life status."
    )

    def execute(self, ctx: AssessmentContext) -> ModuleExecutionResult:
        return self._run_timed(ctx, self._run)

    def _run(self, ctx: AssessmentContext) -> ModuleExecutionResult:
        snap = ctx.snapshot
        engine = (snap.engine or ctx.target.database_type or "").lower()
        version = snap.version or ""
        banner = snap.banner or ""
        edition = snap.build_edition or ""

        findings: list[Finding] = []
        evidence: list[EvidenceItem] = []
        seq = 1
        passed = 0

        network_exposed = ctx.target.host not in ("127.0.0.1", "localhost", "::1") and ctx.target.port is not None
        evaluation = ctx.intel_manager.evaluate_version(
            engine,
            version,
            banner=banner,
            edition=edition,
            config=snap.configuration,
            extensions=snap.procedures_and_extensions,
            network_exposed=network_exposed,
        )

        # Handle Unable to Determine (unknown or unparseable version)
        utd_list = evaluation.get("unable_to_determine", [])
        if utd_list:
            passed += 1
            f, ev = self._create_finding(
                ctx,
                seq_index=seq,
                check_id="CVE-UNABLE-TO-DETERMINE",
                title=f"Unable to Determine Patch/CVE Applicability for {engine.upper()}",
                severity=Severity.INFORMATIONAL,
                cvss_score=0.0,
                cwe="CWE-1104",
                affected_component=f"{engine} (version={version or 'Unknown'})",
                description=(
                    f"TIRdb could not extract a parseable version for {engine.upper()} ({self._target_label(ctx)}). "
                    "Version-based CVE and EOL checks are classified as Unable to Determine."
                ),
                impact="Unverified database software release may conceal known vulnerabilities or EOL exposure.",
                evidence_text=f"Banner='{banner}', Edition='{edition}', Version='{version or 'Unknown'}'.",
                reproduction_steps=[
                    "Verify connectivity or supply read-only version query credentials / banner inspection.",
                ],
                poc=f"Banner: {banner or 'Unavailable'}",
                root_cause="Target did not disclose a structured version string in banner or query output.",
                remediation="Supply authenticated read-only access or inspect target host packages manually.",
                validation_status=ValidationStatus.UNABLE_TO_DETERMINE,
                confidence="Low",
                confidence_score=0.25,
                evidence_payload=evaluation,
            )
            findings.append(f)
            evidence.append(ev)
            return ModuleExecutionResult(
                module_id=self.module_id,
                module_name=self.module_name,
                target=self._target_label(ctx),
                test_description=self.test_description,
                status="Completed",
                tests_passed=passed,
                findings=findings,
                evidence_items=evidence,
                summary="Classified target CVE status as Unable to Determine (unknown version).",
            )

        # EOL check
        eol = evaluation.get("eol")
        if eol:
            passed += 1
            f, ev = self._create_finding(
                ctx,
                seq_index=seq,
                check_id="CVE-EOL-VERSION",
                title=f"End-of-Life Database Version Detected ({engine.upper()} {version})",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L",
                cvss4_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:L/SC:N/SI:N/SA:N",
                severity=Severity.HIGH,
                cwe="CWE-1104",
                affected_component=f"{engine} {version} ({edition or 'Standard'})",
                description=(
                    f"{engine.upper()} branch {eol['branch']} (running {version}) reached vendor End-of-Life on "
                    f"{eol['eol_date']}. No upstream security patches are released."
                ),
                impact="Unpatched vulnerabilities remain permanently exposed without vendor remediation.",
                evidence_text=f"Version={version}, Edition={edition}, Branch={eol['branch']}, EOL={eol['eol_date']}",
                reproduction_steps=[f"Query server version on {self._target_label(ctx)} ({banner or version})."],
                poc=f"Observed version banner: {banner or version}",
                root_cause="Database software has exceeded vendor Extended/LTS support window.",
                remediation=f"Plan upgrade from {engine.upper()} {eol['branch']} to a vendor-supported LTS release.",
                validation_status=ValidationStatus.CONFIRMED_AFFECTED,
                confidence="High",
                confidence_score=0.95,
                evidence_payload={"version": version, "edition": edition, "banner": banner, "eol": eol},
            )
            findings.append(f)
            evidence.append(ev)
            seq += 1

        # Active CVEs (Confirmed Affected & Potentially Affected)
        for cve in evaluation.get("cves", []):
            passed += 1
            val_status: ValidationStatus = cve["validation_status"]
            notes = "; ".join(cve.get("applicability_notes", []))
            kev_flag = bool(cve.get("kev_listed", False))
            epss_val = float(cve["epss_score"]) if cve.get("epss_score") is not None else None

            status_prefix = f"[{val_status.value}]"
            kev_note = " [CISA KEV]" if kev_flag else ""
            epss_note = f" | EPSS: {epss_val:.3f}" if epss_val is not None else ""

            sev = Severity(cve.get("severity", "Medium"))
            if kev_flag and sev == Severity.MEDIUM:
                sev = Severity.HIGH

            conf_str = str(cve.get("confidence", "Medium"))
            conf_score = 0.9 if val_status == ValidationStatus.CONFIRMED_AFFECTED else (0.6 if conf_str == "Medium" else 0.4)

            f, ev = self._create_finding(
                ctx,
                seq_index=seq,
                check_id=cve["cve_id"],
                title=f"{status_prefix}{kev_note} {cve['cve_id']}: {cve['title']}",
                cvss_vector=cve.get("cvss_vector") or None,
                cvss_score=float(cve.get("cvss_score", 5.0)),
                cvss4_vector=str(cve.get("cvss4_vector", "")),
                cvss4_score=float(cve["cvss4_score"]) if cve.get("cvss4_score") is not None else None,
                severity=sev,
                cwe=cve.get("cwe", "CWE-20"),
                affected_component=f"{engine.upper()} {version} ({edition or 'Standard'})",
                description=(
                    f"{cve['description']}\n\nApplicability Assessment ({val_status.value}): {notes}"
                    f"\nBackport/Edition Notes: {cve.get('backport_notes', '')}"
                ),
                impact=(
                    f"Known {cve.get('severity')} vulnerability in {engine.upper()} "
                    f"(fixed in {cve.get('fixed_version', 'vendor update')}){epss_note}."
                ),
                evidence_text=(
                    f"Banner={banner or version} | Edition={edition or 'Unknown'} | "
                    f"KEV={kev_flag} | EPSS={epss_val} | Notes: {notes}"
                ),
                reproduction_steps=[
                    f"Identify server version & edition on {self._target_label(ctx)}.",
                    f"Correlate with advisory {cve.get('advisory_url', '')} and verify package backport/prerequisites.",
                ],
                poc=f"Version: {version}, Edition: {edition or 'Unknown'}, Match: {cve['cve_id']} ({notes})",
                root_cause="Database software release lacks security fix and prerequisites were not mitigated.",
                remediation=cve.get("remediation", "Apply latest vendor security patches."),
                references=[r for r in [cve.get("advisory_url", "")] if r],
                validation_status=val_status,
                confidence=conf_str,
                confidence_score=conf_score,
                cve_ids=[cve["cve_id"]],
                kev_listed=kev_flag,
                epss_score=epss_val,
                evidence_payload=cve,
            )
            findings.append(f)
            evidence.append(ev)
            seq += 1

        mit_count = len(evaluation.get("mitigated", []))
        na_count = len(evaluation.get("not_affected", []))
        if mit_count or na_count or not findings:
            passed += 1
            ev_summary = self._write_evidence_file(
                ctx,
                evidence_id=f"EV-{ctx.engagement.engagement_id}-M10-MATRIX-{seq:03d}",
                finding_id=f"M10-MATRIX-{engine}",
                evidence_type="cve_applicability_matrix",
                title=f"M10 5-State CVE Classification Summary ({engine.upper()} {version})",
                content={
                    "engine": engine,
                    "version": version,
                    "edition": edition,
                    "confirmed_or_potential": len(evaluation.get("cves", [])),
                    "mitigated": [
                        {"cve_id": c["cve_id"], "notes": c.get("applicability_notes", [])}
                        for c in evaluation.get("mitigated", [])
                    ],
                    "not_affected": [
                        {"cve_id": c["cve_id"], "notes": c.get("applicability_notes", [])}
                        for c in evaluation.get("not_affected", [])
                    ],
                },
            )
            evidence.append(ev_summary)

        summary = (
            f"CVE analysis for {engine} {version}: {len(evaluation.get('cves', []))} vulnerable/potential, "
            f"{mit_count} mitigated, {na_count} not affected, EOL={'Yes' if eol else 'No'}."
        )
        return ModuleExecutionResult(
            module_id=self.module_id,
            module_name=self.module_name,
            target=self._target_label(ctx),
            test_description=self.test_description,
            status="Completed",
            tests_passed=passed,
            findings=findings,
            evidence_items=evidence,
            summary=summary,
        )
