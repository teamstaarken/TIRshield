from __future__ import annotations

import hashlib
import re
from typing import Any, Dict, List, Tuple

from app.schemas.finding import Confidence, Finding, Severity, ValidationStatus

SEV_RANK: Dict[Severity, int] = {
    Severity.CRITICAL: 5,
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.INFO: 1,
}

CONF_RANK: Dict[Confidence, int] = {
    Confidence.HIGH: 3,
    Confidence.MEDIUM: 2,
    Confidence.LOW: 1,
}

CWE_RE = re.compile(r"CWE-\d+", re.IGNORECASE)


def _primary_cwe(cwe_str: str) -> str:
    m = CWE_RE.search(cwe_str or "")
    return m.group(0).upper() if m else (cwe_str or "CWE-UNKNOWN").strip().upper()


def _norm_file(path_str: str) -> str:
    return (path_str or "").replace("\\", "/").lstrip("./")


def compute_fingerprint(finding: Finding) -> str:
    """Stable SHA-256 fingerprint: rule_id + normalized file + line + normalized code context."""
    norm_code = re.sub(r"\s+", " ", (finding.code_snippet or "").strip().lower())[:240]
    key = "|".join([
        (finding.rule_id or _primary_cwe(finding.cwe)).strip().lower(),
        _norm_file(finding.affected_file).lower(),
        str(int(finding.line_start or 1)),
        norm_code,
    ])
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def correlate_and_deduplicate(findings: List[Finding], line_tolerance: int = 2) -> Tuple[List[Finding], Dict[str, Any]]:
    """
    Merge overlapping detections from multiple engines (e.g., Opengrep + TIRscr-AST,
    Gitleaks + TIRscr-Secrets, or External SARIF) using SHA-256 fingerprinting and
    same-file/CWE/line proximity while keeping distinct locations separate.
    Returns (unique_instances, reconciliation_stats).
    """
    merged: List[Finding] = []
    fp_index: Dict[str, int] = {}
    merged_count = 0
    excluded_records: List[Dict[str, str]] = []

    for cand in findings:
        cand_file = _norm_file(cand.affected_file)
        cand_cwe = _primary_cwe(cand.cwe)
        cand_fp = cand.fingerprint or compute_fingerprint(cand)
        cand_loc = f"{cand_file}:{cand.line_start}"

        match_idx: int | None = fp_index.get(cand_fp)
        reason = "exact_fingerprint" if match_idx is not None else ""
        if match_idx is None:
            for idx, existing in enumerate(merged):
                if _norm_file(existing.affected_file) != cand_file:
                    continue
                if _primary_cwe(existing.cwe) != cand_cwe:
                    continue
                if abs(existing.line_start - cand.line_start) <= line_tolerance:
                    match_idx = idx
                    reason = f"proximity_merge(cwe={cand_cwe},tol<={line_tolerance})"
                    break

        if match_idx is None:
            copy_f = cand.model_copy(deep=True)
            copy_f.fingerprint = cand_fp
            if cand_loc not in copy_f.occurrences:
                copy_f.occurrences.append(cand_loc)
            fp_index[cand_fp] = len(merged)
            merged.append(copy_f)
            continue

        merged_count += 1
        base = merged[match_idx]
        excluded_records.append({
            "source_finding_id": cand.finding_id,
            "merged_into": base.finding_id,
            "location": cand_loc,
            "reason": reason,
        })

        # Keep highest severity and confidence
        if SEV_RANK[cand.severity] > SEV_RANK[base.severity]:
            base.severity = cand.severity
        if CONF_RANK[cand.confidence] > CONF_RANK[base.confidence]:
            base.confidence = cand.confidence

        # Merge corroborating engine labels without duplication
        engines = {e.strip() for e in base.source_engine.split("+") if e.strip()}
        engines.update(e.strip() for e in cand.source_engine.split("+") if e.strip())
        base.source_engine = " + ".join(sorted(engines))

        # Prefer richer code context snippet if existing is shorter
        if len(cand.code_snippet.strip()) > len(base.code_snippet.strip()):
            base.code_snippet = cand.code_snippet
        if not base.severity_rationale and cand.severity_rationale:
            base.severity_rationale = cand.severity_rationale
        if not base.remediation_example and cand.remediation_example:
            base.remediation_example = cand.remediation_example
        # Preserve richer multi-hop taint paths (and taint-flow rule metadata) when merging with pattern hits
        if len((cand.source_to_sink or "").strip()) > len((base.source_to_sink or "").strip()):
            base.source_to_sink = cand.source_to_sink
            if "TIRscr-Taint" in (cand.source_engine or "") and "->" in (cand.source_to_sink or ""):
                base.rule_id = cand.rule_id
                base.vulnerability_name = cand.vulnerability_name
                base.attack_scenario = cand.attack_scenario
        if cand_loc not in base.occurrences:
            base.occurrences.append(cand_loc)

        # Preserve secret flag if either engine flagged it as a secret
        base.is_secret = base.is_secret or cand.is_secret

        # Expand line span to cover both detections
        base.line_start = min(base.line_start, cand.line_start)
        base.line_end = max(base.line_end, cand.line_end)

    group_keys = {(f.rule_id or _primary_cwe(f.cwe), f.validation_status.value) for f in merged}
    status_counts = {
        "confirmed_count": sum(1 for f in merged if f.validation_status == ValidationStatus.CONFIRMED),
        "potential_count": sum(1 for f in merged if f.validation_status == ValidationStatus.POTENTIAL),
        "requires_review_count": sum(1 for f in merged if f.validation_status == ValidationStatus.REQUIRES_REVIEW),
        "false_positive_count": sum(1 for f in merged if f.validation_status == ValidationStatus.FALSE_POSITIVE),
        "accepted_risk_count": sum(1 for f in merged if f.validation_status == ValidationStatus.ACCEPTED_RISK),
        "suppressed_count": sum(1 for f in merged if f.validation_status == ValidationStatus.SUPPRESSED),
    }
    stats: Dict[str, Any] = {
        "raw_count": len(findings),
        "deduped_count": len(merged),
        "unique_instances": len(merged),
        "merged_count": merged_count,
        "consolidated_groups": len(group_keys),
        **status_counts,
        "excluded_records": excluded_records[:200],
    }
    return merged, stats


def _sarif_level_to_severity(level: str, sec_score: Any = None) -> Severity:
    if sec_score is not None:
        try:
            score = float(sec_score)
            if score >= 9.0:
                return Severity.CRITICAL
            if score >= 7.0:
                return Severity.HIGH
            if score >= 4.0:
                return Severity.MEDIUM
            if score > 0.0:
                return Severity.LOW
        except (TypeError, ValueError):
            pass

    lvl = (level or "warning").lower()
    if lvl == "error":
        return Severity.HIGH
    if lvl == "warning":
        return Severity.MEDIUM
    if lvl == "note":
        return Severity.LOW
    return Severity.INFO


def parse_sarif_to_findings(sarif_doc: Dict[str, Any], default_engine: str = "External-SARIF") -> List[Finding]:
    """Ingest a standard SARIF 2.1.0 JSON document into TIRscr Finding objects."""
    findings: List[Finding] = []
    counter = 0

    for run in sarif_doc.get("runs", []):
        driver = run.get("tool", {}).get("driver", {})
        tool_name = driver.get("name") or default_engine

        # Index rule metadata by ruleId
        rules_meta: Dict[str, Dict[str, Any]] = {}
        for rule in driver.get("rules", []):
            rid = rule.get("id")
            if rid:
                rules_meta[rid] = rule

        for res in run.get("results", []):
            counter += 1
            rule_id = str(res.get("ruleId") or f"SARIF-{counter:04d}")
            rmeta = rules_meta.get(rule_id, {})
            rprops = rmeta.get("properties", {})
            res_props = res.get("properties", {})

            # Extract CWE & OWASP tags from rule/result properties
            tags = list(rprops.get("tags", [])) + list(res_props.get("tags", []))
            cwe_matches = []
            owasp_matches = []
            for t in tags:
                ts = str(t)
                m = CWE_RE.search(ts)
                if m:
                    cwe_matches.append(m.group(0).upper())
                if "owasp" in ts.lower() or re.match(r"^A\d{2}:20\d{2}", ts):
                    owasp_matches.append(ts)

            cwe_val = ", ".join(sorted(set(cwe_matches))) if cwe_matches else "CWE-Unknown"
            owasp_val = ", ".join(sorted(set(owasp_matches))) if owasp_matches else "OWASP-Unmapped"

            locs = res.get("locations") or []
            phys = locs[0].get("physicalLocation", {}) if locs else {}
            uri = phys.get("artifactLocation", {}).get("uri", "unknown")
            region = phys.get("region", {})
            start_line = int(region.get("startLine", 1))
            end_line = int(region.get("endLine", start_line))
            snippet_text = region.get("snippet", {}).get("text", "")

            msg_text = res.get("message", {}).get("text", "") or rmeta.get("fullDescription", {}).get("text", "")
            short_title = rmeta.get("shortDescription", {}).get("text") or rmeta.get("name") or rule_id
            sec_score = res_props.get("security-severity", rprops.get("security-severity"))
            sev = _sarif_level_to_severity(res.get("level", "warning"), sec_score)

            findings.append(
                Finding(
                    finding_id=f"TIR-SARIF-{counter:04d}",
                    vulnerability_name=str(short_title),
                    severity=sev,
                    cwe=cwe_val,
                    owasp_mapping=owasp_val,
                    affected_file=_norm_file(str(uri)),
                    line_start=start_line,
                    line_end=end_line,
                    code_snippet=(snippet_text or msg_text or rule_id).strip(),
                    description=msg_text or f"Imported SARIF finding from {tool_name} ({rule_id}).",
                    impact="Review security impact in the context of the target application.",
                    attack_scenario=f"Refer to {tool_name} rule {rule_id} execution trace.",
                    recommendation=rmeta.get("help", {}).get("text") or "Apply remediation guidance for the flagged CWE.",
                    confidence=Confidence.MEDIUM,
                    source_engine=f"SARIF:{tool_name}",
                    rule_id=rule_id,
                    is_secret=("CWE-798" in cwe_val or "CWE-321" in cwe_val),
                )
            )
    return findings