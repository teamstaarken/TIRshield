"""TIRweb Version 1.0.0 Release Verification, Self-Security Audit & Checksum Generator."""

from __future__ import annotations

import hashlib
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent

SECURITY_CHECKS: list[tuple[str, re.Pattern[str]]] = [
    ("subprocess_shell_true", re.compile(r"shell\s*=\s*True")),
    ("dynamic_eval_or_exec", re.compile(r"\b(?:eval|exec)\s*\(")),
    ("pickle_deserialization", re.compile(r"\bpickle\.loads?\s*\(")),
    ("unsafe_yaml_load", re.compile(r"\byaml\.load\s*\(")),
]


def run_self_security_scan() -> list[str]:
    """Scan tirweb/ source code for common Python security anti-patterns."""
    issues: list[str] = []
    for py_file in sorted((ROOT / "tirweb").rglob("*.py")):
        text = py_file.read_text(encoding="utf-8")
        for label, pattern in SECURITY_CHECKS:
            if pattern.search(text):
                issues.append(f"{label} matched in {py_file.relative_to(ROOT)}")
    return issues


def generate_checksums(output_file: Path) -> Path:
    """Compute SHA-256 checksums for all authoritative v1.0.0 source, rule, and doc artifacts."""
    lines: list[str] = []
    include_dirs = ("tirweb", "rules", "scripts", "samples", "deployment")
    root_files = ("VERSION", "pyproject.toml", "requirements.txt", "Dockerfile", "README.md", "CHANGELOG.md")

    targets: list[Path] = []
    for rf in root_files:
        p = ROOT / rf
        if p.exists():
            targets.append(p)
    for d in include_dirs:
        dp = ROOT / d
        if dp.exists():
            for fp in sorted(dp.rglob("*")):
                if fp.is_file() and "__pycache__" not in fp.parts:
                    targets.append(fp)

    for fp in targets:
        digest = hashlib.sha256(fp.read_bytes()).hexdigest()
        rel = fp.relative_to(ROOT).as_posix()
        lines.append(f"{digest}  {rel}")

    output_file.parent.mkdir(parents=True, exist_ok=True)
    output_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return output_file


def main() -> int:
    sec_issues = run_self_security_scan()
    if sec_issues:
        print("SELF-SECURITY AUDIT FAILED:", sec_issues, file=sys.stderr)
        return 1
    print("Self-security static scan passed (0 issues across tirweb/).")

    for cmd in (
        [sys.executable, "-m", "ruff", "check", "tirweb", "tests", "scripts"],
        [sys.executable, "-m", "mypy", "tirweb"],
        [sys.executable, "-m", "tirweb.cli", "validate", "--checklist", "rules/tirweb_checklist_v1.yaml"],
        [sys.executable, "-m", "tirweb.cli", "validate", "--checklist", "rules/tirweb_wstg_v42_full.yaml"],
        [sys.executable, "-m", "tirweb.cli", "validate", "--checklist", "rules/tirweb_api_v1.yaml"],
    ):
        proc = subprocess.run(cmd, cwd=ROOT, check=False)
        if proc.returncode != 0:
            return proc.returncode

    checksum_path = generate_checksums(ROOT / "docs" / "10_Release_Notes" / "SHA256SUMS.txt")
    print(f"Checksums generated: {checksum_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
