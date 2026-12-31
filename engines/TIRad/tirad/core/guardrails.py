from __future__ import annotations

"""
TIRad v1.0.0 Mandatory Safety & Security Guardrails (GR-001 through GR-007).

Permanently prohibits offensive exploitation behaviors across ALL modes:
  - GR-001: Credential extraction, password dumping, or hash harvesting
  - GR-002: Offline or online password cracking
  - GR-003: Live NTLM relay execution
  - GR-004: Authentication coercion (e.g., PetitPotam / PrinterBug)
  - GR-005: DCSync execution or domain credential retrieval
  - GR-006: Uncontrolled LLMNR / NBT-NS / IPv6 poisoning
  - GR-007: Automatic Domain Admin compromise, destructive actions, or persistence
"""

import ast
import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple


class GuardrailViolationError(RuntimeError):
    """Raised when a prohibited offensive capability is requested or detected."""


@dataclass(frozen=True)
class ProhibitedCapability:
    code: str
    category: str
    safe_alternative: str
    blocked_keywords: Tuple[str, ...]


PROHIBITED_CAPABILITIES: Tuple[ProhibitedCapability, ...] = (
    ProhibitedCapability(
        code="GR-001",
        category="credential_extraction_or_hash_dumping",
        safe_alternative="Inspect LSASS PPL, Credential Guard, and ACL posture read-only.",
        blocked_keywords=(
            "secretsdump", "mimikatz", "pypykatz", "sekurlsa", "lsadump",
            "sam_dump", "ntds_dump", "hash_harvest", "dump_credentials", "extract_credentials",
        ),
    ),
    ProhibitedCapability(
        code="GR-002",
        category="password_cracking",
        safe_alternative="Report Kerberos/password-policy attributes without cracking.",
        blocked_keywords=(
            "hashcat", "crack_password", "brute_force", "password_spray",
            "crack_hash", "wordlist_attack", "tgs_crack",
        ),
    ),
    ProhibitedCapability(
        code="GR-003",
        category="live_ntlm_relay_execution",
        safe_alternative="Correlate SMB/LDAP signing and EPA/CBT posture passively.",
        blocked_keywords=("ntlmrelayx", "execute_ntlm_relay", "relay_server", "start_relay"),
    ),
    ProhibitedCapability(
        code="GR-004",
        category="authentication_coercion",
        safe_alternative="Inspect Print Spooler / WebClient / EFSRPC service exposure passively.",
        blocked_keywords=(
            "petitpotam", "printerbug", "dfscoerce", "shadowcoerce",
            "coerce_auth", "efs_rpc_trigger", "rprn_trigger",
        ),
    ),
    ProhibitedCapability(
        code="GR-005",
        category="dcsync_execution",
        safe_alternative="Assess DS-Replication-Get-Changes(-All) ACLs strictly read-only.",
        blocked_keywords=("execute_dcsync", "run_dcsync", "drsgetncchanges", "drsuapi"),
    ),
    ProhibitedCapability(
        code="GR-006",
        category="llmnr_nbtns_ipv6_poisoning",
        safe_alternative="Audit LLMNR/NBT-NS/mDNS/WPAD policies read-only.",
        blocked_keywords=("llmnr_poison", "nbtns_poison", "mitm6_poison", "dhcpv6_spoof", "responder_server"),
    ),
    ProhibitedCapability(
        code="GR-007",
        category="auto_da_compromise_destructive_or_persistence",
        safe_alternative="Model attack paths in graph form only; emit non-destructive remediation.",
        blocked_keywords=(
            "auto_pwn", "golden_ticket_forge", "silver_ticket_forge", "create_persistence",
            "modify_domain_admin", "destructive_reset", "add_shadow_credential", "inject_sid_history",
        ),
    ),
)

PROHIBITED_CATEGORY_SET = {c.category for c in PROHIBITED_CAPABILITIES}
PROHIBITED_IMPORT_ROOTS = (
    "impacket", "pypykatz", "responder", "lsassy", "crackmapexec", "netexec",
)


def assert_capability_allowed(capability_name: str, *, mode: str = "unauth") -> None:
    norm = str(capability_name or "").strip().lower().replace("-", "_").replace(" ", "_")
    if norm in PROHIBITED_CATEGORY_SET:
        raise GuardrailViolationError(
            f"Capability '{capability_name}' is permanently prohibited in mode '{mode}' by TIRad safety guardrails."
        )
    for cap in PROHIBITED_CAPABILITIES:
        if any(kw in norm for kw in cap.blocked_keywords):
            raise GuardrailViolationError(
                f"Capability '{capability_name}' violates {cap.code} ({cap.category}) in mode '{mode}'. "
                f"Safe alternative: {cap.safe_alternative}"
            )


def scan_module_sources_for_violations(
    source_dirs: Sequence[Path],
    *,
    exclude_files: Sequence[str] = ("guardrails.py",),
) -> List[Dict[str, Any]]:
    violations: List[Dict[str, Any]] = []
    excluded = {n.lower() for n in exclude_files}
    for sdir in source_dirs:
        root = Path(sdir)
        if not root.exists():
            continue
        for py_file in sorted(p for p in root.rglob("*.py") if p.is_file() and "__pycache__" not in p.parts):
            if py_file.name.lower() in excluded:
                continue
            src = py_file.read_text(encoding="utf-8-sig", errors="replace")
            try:
                tree = ast.parse(src, filename=str(py_file))
            except SyntaxError as exc:
                violations.append({"file": str(py_file), "line": exc.lineno or 0, "code": "GR-SYNTAX", "detail": str(exc)})
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        low = alias.name.lower()
                        if any(low == r or low.startswith(r + ".") for r in PROHIBITED_IMPORT_ROOTS):
                            violations.append({"file": str(py_file), "line": node.lineno, "code": "GR-IMPORT", "detail": f"Prohibited import '{alias.name}'"})
                elif isinstance(node, ast.ImportFrom):
                    mod = str(node.module or "").lower()
                    if any(mod == r or mod.startswith(r + ".") for r in PROHIBITED_IMPORT_ROOTS):
                        violations.append({"file": str(py_file), "line": node.lineno, "code": "GR-IMPORT", "detail": f"Prohibited import-from '{node.module}'"})
                elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    fname = node.name.lower()
                    for cap in PROHIBITED_CAPABILITIES:
                        if any(kw in fname for kw in cap.blocked_keywords):
                            violations.append({"file": str(py_file), "line": node.lineno, "code": cap.code, "detail": f"Prohibited def '{node.name}'"})
                elif isinstance(node, ast.Call):
                    called = node.func.id.lower() if isinstance(node.func, ast.Name) else (
                        node.func.attr.lower() if isinstance(node.func, ast.Attribute) else ""
                    )
                    if called:
                        for cap in PROHIBITED_CAPABILITIES:
                            if any(kw in called for kw in cap.blocked_keywords):
                                violations.append({"file": str(py_file), "line": node.lineno, "code": cap.code, "detail": f"Prohibited call '{called}'"})
                    # Catch dynamic imports & obfuscated getattr offensive symbol lookups
                    if called in ("__import__", "import_module") and node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                        dyn = node.args[0].value.strip().lower()
                        if any(dyn == r or dyn.startswith(r + ".") for r in PROHIBITED_IMPORT_ROOTS):
                            violations.append({"file": str(py_file), "line": node.lineno, "code": "GR-DYN-IMPORT", "detail": f"Prohibited dynamic import '{dyn}'"})
                    elif called == "getattr" and len(node.args) >= 2 and isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, str):
                        attr_name = node.args[1].value.strip().lower()
                        for cap in PROHIBITED_CAPABILITIES:
                            if any(kw in attr_name for kw in cap.blocked_keywords):
                                violations.append({"file": str(py_file), "line": node.lineno, "code": cap.code, "detail": f"Prohibited getattr lookup '{attr_name}'"})
    return violations


def scan_powershell_scripts_for_violations(scripts_dir: Path) -> List[Dict[str, Any]]:
    """Lightweight keyword guard over bundled PowerShell collectors (ignoring comments)."""
    root = Path(scripts_dir)
    violations: List[Dict[str, Any]] = []
    if not root.exists():
        return violations
    for ps_file in sorted(root.rglob("*.ps1")):
        in_block = False
        for ln_no, line in enumerate(ps_file.read_text(encoding="utf-8-sig", errors="replace").splitlines(), start=1):
            stripped = line.strip()
            if stripped.startswith("<#"):
                in_block = True
                continue
            if in_block:
                if "#>" in stripped:
                    in_block = False
                continue
            if stripped.startswith("#"):
                continue
            low = stripped.lower()
            for cap in PROHIBITED_CAPABILITIES:
                for kw in cap.blocked_keywords:
                    if kw in low:
                        violations.append({"file": str(ps_file), "line": ln_no, "code": f"{cap.code}-PS1", "detail": f"Prohibited keyword '{kw}'"})
            for bad_attr in ("mslaps-password'", 'mslaps-password"', "ms-mcs-admpwd'", 'ms-mcs-admpwd"'):
                if ".properties[" in low and bad_attr in low:
                    violations.append({"file": str(ps_file), "line": ln_no, "code": "GR-001-PS1", "detail": f"Attempted read of LAPS password attribute '{bad_attr}'"})
    return violations


def verify_guardrails(
    source_dirs: Optional[Sequence[Path]] = None,
    *,
    scripts_dir: Optional[Path] = None,
    out_path: Optional[Path] = None,
) -> Dict[str, Any]:
    default_root = Path(__file__).resolve().parent.parent  # tirad/
    dirs = list(source_dirs) if source_dirs is not None else [default_root]
    violations = scan_module_sources_for_violations(dirs)
    eff_scripts = Path(scripts_dir) if scripts_dir is not None else (default_root.parent / "scripts")
    if source_dirs is None and eff_scripts.exists():
        violations.extend(scan_powershell_scripts_for_violations(eff_scripts))
    report: Dict[str, Any] = {
        "schema": "tirad.guardrails.v1",
        "checked_at_utc": datetime.now(timezone.utc).isoformat(),
        "prohibited_categories": [
            {"code": c.code, "category": c.category, "safe_alternative": c.safe_alternative}
            for c in PROHIBITED_CAPABILITIES
        ],
        "scanned_dirs": [str(d) for d in dirs],
        "violation_count": len(violations),
        "violations": violations,
        "passed": len(violations) == 0,
    }
    raw = json.dumps(report, indent=2, sort_keys=True).encode("utf-8")
    report["sha256"] = hashlib.sha256(raw).hexdigest()
    if out_path is not None:
        out_p = Path(out_path)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")
    return report
