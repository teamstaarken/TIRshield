from __future__ import annotations

"""
TIRad v1.0.0 Canonical Schema.

Every Finding exposes all 13 mandatory Definition-of-Done fields directly:
  1. finding_id        (e.g. TIRAD-ACL-001)
  2. module            (e.g. TIRAD-ACL)
  3. title
  4. asset
  5. severity
  6. confidence
  7. evidence          (dict; hashed & timestamped)
  8. impact
  9. attack_path_ref   (e.g. AP-0001 or NONE)
  10. mitre_attack     (list of ATT&CK technique IDs)
  11. remediation
  12. validation_steps (non-destructive, read-only verification steps)
  13. status

Plus manual-pentest-grade delivery metadata:
  - cwe, cvss, effort, owner_team, references, compliance,
    evidence_state (`observed` / `inferred` / `validated`), zone, risk_score_10.
"""

import hashlib
import json
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List


class EvidenceState(str, Enum):
    OBSERVED = "observed"
    INFERRED = "inferred"
    VALIDATED = "validated"


class FindingStatus(str, Enum):
    FAIL = "Fail"
    VERIFIED_PASS = "Verified Pass"
    NOT_ASSESSED = "Not Assessed"
    MANUAL_REQUIRED = "Manual Required"
    OBSERVATION = "Observation"
    BLOCKED_BY_SCOPE = "Blocked by Scope"


class Severity(str, Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Info"


class Confidence(str, Enum):
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"


REQUIRED_FINDING_FIELDS: tuple[str, ...] = (
    "finding_id",
    "module",
    "title",
    "asset",
    "severity",
    "confidence",
    "evidence",
    "impact",
    "attack_path_ref",
    "mitre_attack",
    "remediation",
    "validation_steps",
    "status",
)


def compute_evidence_hash(evidence: Dict[str, Any]) -> str:
    """Compute canonical SHA-256 hash over an evidence dictionary."""
    canonical = json.dumps(evidence, sort_keys=True, default=str, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


@dataclass
class Finding:
    # 13 mandatory Definition-of-Done fields
    finding_id: str
    module: str
    title: str
    asset: str
    severity: Severity
    confidence: Confidence
    evidence: Dict[str, Any] = field(default_factory=dict)
    impact: str = ""
    attack_path_ref: str = "NONE"
    mitre_attack: List[str] = field(default_factory=list)
    remediation: str = ""
    validation_steps: List[str] = field(default_factory=list)
    status: FindingStatus = FindingStatus.OBSERVATION

    # Analytical & manual-pentest delivery metadata
    summary: str = ""
    evidence_state: EvidenceState = EvidenceState.OBSERVED
    zone: str = ""
    risk_score_10: float = 0.0
    risk_band: str = "Info"
    evidence_hash: str = ""
    timestamp_utc: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    compliance: List[Dict[str, str]] = field(default_factory=list)
    cwe: str = ""
    cvss: float = 0.0
    effort: str = ""
    owner_team: str = ""
    references: List[str] = field(default_factory=list)
    likelihood: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.evidence, dict):
            self.evidence = {"raw": str(self.evidence)}
        self.evidence.setdefault("timestamp_utc", self.timestamp_utc)
        if not self.cwe and self.evidence.get("cwe"):
            self.cwe = str(self.evidence["cwe"])
        if not self.cvss and self.evidence.get("cvss") is not None:
            try:
                self.cvss = float(self.evidence["cvss"])
            except (TypeError, ValueError):
                self.cvss = 0.0
        if not self.evidence_hash:
            self.evidence_hash = compute_evidence_hash(self.evidence)

    def refresh_evidence_hash(self) -> str:
        self.evidence.setdefault("timestamp_utc", self.timestamp_utc)
        self.evidence_hash = compute_evidence_hash(self.evidence)
        return self.evidence_hash

    @property
    def fingerprint(self) -> str:
        norm_asset = re.sub(r"[A-Za-z]:\\|/", "|", str(self.asset)).strip().lower()
        raw = f"{self.finding_id}|{self.title}|{norm_asset}".encode("utf-8")
        return hashlib.sha256(raw).hexdigest()[:16]

    def to_dict(self) -> Dict[str, Any]:
        raw = asdict(self)
        raw["severity"] = self.severity.value if isinstance(self.severity, Enum) else str(self.severity)
        raw["confidence"] = self.confidence.value if isinstance(self.confidence, Enum) else str(self.confidence)
        raw["status"] = self.status.value if isinstance(self.status, Enum) else str(self.status)
        raw["evidence_state"] = (
            self.evidence_state.value if isinstance(self.evidence_state, Enum) else str(self.evidence_state)
        )
        raw["fingerprint"] = self.fingerprint
        return raw


@dataclass
class ScanReport:
    engagement_id: str
    scope_summary: str
    assessment_mode: str = "unauth"
    tool_version: str = "1.0.0"
    generated_at_utc: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    findings: List[Finding] = field(default_factory=list)
    assets: List[Dict[str, Any]] = field(default_factory=list)
    attack_paths: Dict[str, Any] = field(default_factory=dict)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def summary_counts(self) -> Dict[str, int]:
        counts = {
            "total": len(self.findings),
            "fail": 0,
            "verified_pass": 0,
            "observation": 0,
            "manual_required": 0,
            "not_assessed": 0,
            "blocked_by_scope": 0,
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0,
            "observed": 0,
            "inferred": 0,
            "validated": 0,
        }
        for f in self.findings:
            st = f.status.value.lower().replace(" ", "_")
            if st in counts:
                counts[st] += 1
            if f.status == FindingStatus.FAIL:
                sev = f.severity.value.lower()
                if sev in counts:
                    counts[sev] += 1
            es = f.evidence_state.value.lower()
            if es in counts:
                counts[es] += 1
        return counts

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tool": "TIRad",
            "tool_version": self.tool_version,
            "engagement_id": self.engagement_id,
            "scope_summary": self.scope_summary,
            "assessment_mode": self.assessment_mode,
            "generated_at_utc": self.generated_at_utc,
            "summary": self.summary_counts(),
            "assets": self.assets,
            "attack_paths": self.attack_paths,
            "metadata": self.metadata,
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, default=str)

    def content_sha256(self) -> str:
        return hashlib.sha256(self.to_json().encode("utf-8")).hexdigest()
