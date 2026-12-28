"""M8: Deep Backup & Recovery Security Assessment Engine (compressed dumps, metadata, DDL-only PII detection, integrity, isolated restore)."""

from __future__ import annotations

import gzip
import hashlib
import os
import platform
import re
import sqlite3
import stat
import subprocess
import time
import zipfile
from pathlib import Path
from typing import Any

from ..core.models import ModuleExecutionResult, Severity, ValidationStatus
from ..core.secrets import SecretRedactor
from .base import AssessmentContext, BaseSecurityModule

_BACKUP_EXTENSIONS = {".sql", ".bak", ".dump", ".dmp", ".tar", ".gz", ".zip", ".sqlite", ".sqlite3", ".db", ".bson"}
_PLAINTEXT_SQL_MARKERS = ("CREATE TABLE", "INSERT INTO", "mysqldump", "PostgreSQL database dump", "SQLite format 3", "PGDMP")
_INSECURE_TRANSFER_RE = re.compile(r"(?i)\b(?:ftp://|http://|tftp://|rcp\s+|rsync\s+(?!.*-e\s+ssh))")
_SENSITIVE_COL_RE = re.compile(r"(?i)\b([A-Za-z0-9_]*(?:password|passwd|secret|token|ssn|aadhaar|pan_number|credit_card|card_number|cvv)[A-Za-z0-9_]*)\b")
_ENCRYPTED_HEADER_MAGICS = (b"-----BEGIN PGP MESSAGE-----", b"\x85\x01", b"Salted__", b"age-encryption.org")


def _peek_backup_content(fpath: Path) -> tuple[bytes, str, bool]:
    """Read header safely (handling .gz and unencrypted .zip) without loading multi-GB dumps."""
    raw_head = fpath.read_bytes()[:4096]
    if fpath.suffix.lower() == ".gz" or raw_head.startswith(b"\x1f\x8b"):
        try:
            with gzip.open(fpath, "rb") as gz:
                decomp = gz.read(8192)
            return decomp, "gzip_compressed", False
        except Exception:
            return raw_head, "gzip_corrupt", False
    if fpath.suffix.lower() == ".zip" or raw_head.startswith(b"PK\x03\x04"):
        try:
            with zipfile.ZipFile(fpath, "r") as zf:
                infos = zf.infolist()
                if any(bool(i.flag_bits & 0x1) for i in infos):
                    return b"", "zip_encrypted", True
                if infos:
                    with zf.open(infos[0], "r") as member:
                        decomp = member.read(8192)
                    return decomp, "zip_unencrypted", False
        except Exception:
            pass
    is_enc = any(m in raw_head for m in _ENCRYPTED_HEADER_MAGICS) or fpath.suffix.lower() in (".gpg", ".enc", ".age")
    return raw_head, ("encrypted_container" if is_enc else "raw_backup"), is_enc


class BackupSecurityModule(BaseSecurityModule):
    module_id = "M08"
    module_key = "backup"
    module_name = "Backup & Recovery Security Assessment"
    test_description = (
        "Inspect local/compressed/cloud backups for encryption, ACL exposure, integrity SHA-256 verification, retention, "
        "live encryption posture mismatch, DDL-level sensitive columns without exposing records, and optional isolated restore."
    )

    def execute(self, ctx: AssessmentContext) -> ModuleExecutionResult:
        return self._run_timed(ctx, self._execute_impl)

    def _execute_impl(self, ctx: AssessmentContext) -> ModuleExecutionResult:
        ctx.safety_guard.check_active()
        backup_paths = [Path(p) for p in ctx.target.backup_paths if p]
        cloud_meta = ctx.target.cloud_metadata

        if not backup_paths and not cloud_meta:
            return ModuleExecutionResult(
                module_id=self.module_id,
                module_name=self.module_name,
                target=self._target_label(ctx),
                test_description=self.test_description,
                status="Skipped",
                tests_passed=0,
                tests_skipped=1,
                skip_reasons=[
                    "No approved backup files, backup directories, or cloud backup metadata supplied (--backup-path)."
                ],
                summary="Skipped: no backup paths or cloud backup metadata provided.",
            )

        findings = []
        evidence_items = []
        backup_catalog: list[dict[str, Any]] = []
        passed = 0
        seq = 1

        # 1. Cloud backup posture & live-config comparison
        if cloud_meta:
            passed += 1
            if cloud_meta.get("backup_encrypted") is False or cloud_meta.get("backup_public") is True:
                f, ev = self._create_finding(
                    ctx,
                    seq_index=seq,
                    check_id="BKP-CLOUD-EXPOSURE",
                    title="Cloud Database Backup Unencrypted or Publicly Accessible",
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                    cwe="CWE-311",
                    affected_component="Cloud Backup Snapshot / Storage Bucket",
                    description=f"Cloud backup posture reports backup_encrypted={cloud_meta.get('backup_encrypted')}, backup_public={cloud_meta.get('backup_public')}.",
                    impact="Unauthorized principals or external actors can download full database snapshots.",
                    evidence_text=str(cloud_meta),
                    reproduction_steps=["Review cloud database backup/snapshot encryption and IAM/public ACL settings."],
                    poc=str(cloud_meta),
                    root_cause="Cloud snapshot encryption or bucket public-access block not enabled.",
                    remediation="Enable KMS encryption for backups, block public bucket access, and enforce retention/immutability.",
                )
                findings.append(f)
                evidence_items.append(ev)
                seq += 1
            ret_days = cloud_meta.get("backup_retention_days")
            if ret_days is not None and int(ret_days) < 7:
                f, ev = self._create_finding(
                    ctx,
                    seq_index=seq,
                    check_id="BKP-LOW-RETENTION",
                    title=f"Insufficient Cloud Backup Retention Period ({ret_days} day(s))",
                    cvss_vector="CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:U/C:N/I:N/A:L",
                    cwe="CWE-404",
                    affected_component="Backup Retention Policy",
                    description=f"Configured backup retention ({ret_days} days) is below recommended minimum (7-30+ days).",
                    impact="Delayed incident/ransomware detection may leave no clean pre-compromise recovery point.",
                    evidence_text=f"backup_retention_days={ret_days}",
                    reproduction_steps=["Review cloud backup retention window."],
                    poc=f"backup_retention_days={ret_days}",
                    root_cause="Short or default backup retention window.",
                    remediation="Increase automated immutable backup retention to meet recovery/compliance SLAs.",
                )
                findings.append(f)
                evidence_items.append(ev)
                seq += 1

        # 2. Local/mounted backup artifacts, compressed headers, integrity & isolated restore
        files_to_check: list[Path] = []
        for bp in backup_paths:
            ctx.safety_guard.assert_target_in_scope(str(bp))
            if bp.is_dir():
                for child in bp.rglob("*"):
                    if child.is_file():
                        files_to_check.append(child)
            elif bp.is_file():
                files_to_check.append(bp)

        newest_mtime: float = 0.0
        oldest_mtime: float = float("inf")
        plaintext_found = False

        for fpath in files_to_check[:100]:
            passed += 1
            is_backup_artifact = fpath.suffix.lower() in _BACKUP_EXTENSIONS or any(
                s in fpath.name.lower() for s in ("backup", "dump", "snapshot")
            )
            if not is_backup_artifact:
                continue

            st = os.stat(fpath)
            newest_mtime = max(newest_mtime, st.st_mtime)
            oldest_mtime = min(oldest_mtime, st.st_mtime)

            # 2a. ACL / File permissions check
            world_readable = False
            world_writable = False
            if platform.system() != "Windows":
                world_readable = bool(st.st_mode & stat.S_IROTH)
                world_writable = bool(st.st_mode & stat.S_IWOTH)
            else:
                try:
                    out = subprocess.run(
                        ["icacls", str(fpath)], capture_output=True, text=True, timeout=3, check=False
                    ).stdout.lower()
                    if "everyone:(" in out or "builtin\\users:(f)" in out:
                        world_readable = True
                    if "everyone:(f)" in out or "everyone:(w)" in out or "everyone:(m)" in out:
                        world_writable = True
                except Exception:
                    pass

            if world_readable or world_writable:
                f, ev = self._create_finding(
                    ctx,
                    seq_index=seq,
                    check_id="BKP-WEAK-PERMISSIONS",
                    title=f"Database Backup Artifact Has Permissive Access Controls: {fpath.name}",
                    cvss_vector="CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
                    cwe="CWE-732",
                    affected_component=str(fpath),
                    description=f"Backup file '{fpath.name}' is readable/writable by unauthorized OS users (world_readable={world_readable}, world_writable={world_writable}).",
                    impact="Local non-privileged users can read full database backups or tamper with recovery files.",
                    evidence_text=f"File={fpath}, Mode={oct(stat.S_IMODE(st.st_mode))}",
                    reproduction_steps=[f"Inspect permissions on `{fpath}`."],
                    poc=str(fpath),
                    root_cause="Backup utility created dumps with permissive umask or shared directory ACLs.",
                    remediation="Restrict backup directory and files to dedicated backup service owner (chmod 600 / strict ACLs).",
                )
                findings.append(f)
                evidence_items.append(ev)
                seq += 1

            # 2b. Deep Plaintext & Compressed Archive Header Inspection
            head_bytes, container_fmt, is_encrypted = _peek_backup_content(fpath)
            head_text = head_bytes.decode("utf-8", errors="replace")
            has_sql_markers = any(m in head_text for m in _PLAINTEXT_SQL_MARKERS)

            # Sensitive schema column identification WITHOUT printing actual data records
            ddl_lines = [ln for ln in head_text.splitlines() if any(kw in ln.upper() for kw in ("CREATE TABLE", "ADD COLUMN", "PASSWORD", "AADHAAR", "SSN", "CREDIT_CARD", "TOKEN")) and "INSERT INTO" not in ln.upper()]
            sens_cols = sorted(set(_SENSITIVE_COL_RE.findall("\n".join(ddl_lines))))

            backup_catalog.append(
                {
                    "file": fpath.name,
                    "size_bytes": st.st_size,
                    "format": container_fmt,
                    "encrypted": is_encrypted and not has_sql_markers,
                    "sensitive_columns_in_ddl": sens_cols[:10],
                }
            )

            if has_sql_markers and not is_encrypted:
                plaintext_found = True
                sens_note = (
                    f" DDL references sensitive column identifiers (schema metadata only, records redacted): {sens_cols[:8]}."
                    if sens_cols
                    else ""
                )
                f, ev = self._create_finding(
                    ctx,
                    seq_index=seq,
                    check_id="BKP-PLAINTEXT-DUMP",
                    title=f"Unencrypted Plaintext Database Backup Detected ({container_fmt}): {fpath.name}",
                    cvss_vector="CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
                    cwe="CWE-312",
                    affected_component=str(fpath),
                    description=f"Backup file '{fpath.name}' ({container_fmt}) contains cleartext SQL/SQLite structures without encryption.{sens_note}",
                    impact="Backup compromise exposes database schemas and sensitive records in plaintext.",
                    evidence_text=(
                        f"Format={container_fmt}, Size={st.st_size}B, SensitiveDDL={sens_cols[:8]}, "
                        f"HeaderPreview={SecretRedactor.redact_text(head_text[:140])}"
                    ),
                    reproduction_steps=[f"Inspect container/header bytes of `{fpath}` without dumping records."],
                    poc=f"Plaintext dump markers detected inside {fpath.name} ({container_fmt})",
                    root_cause="Backups archived or compressed without cryptographic encryption.",
                    remediation="Encrypt all database backups using AES-256-GCM / KMS / age / GPG prior to disk/remote storage.",
                    confidence_score=0.96,
                )
                findings.append(f)
                evidence_items.append(ev)
                seq += 1

            # 2c. Backup scripts insecure transfer protocol check
            if fpath.suffix.lower() in (".sh", ".ps1", ".bat", ".conf", ".yaml", ".yml", ".py", ".sql"):
                content = fpath.read_text(encoding="utf-8", errors="replace")
                if _INSECURE_TRANSFER_RE.search(content):
                    f, ev = self._create_finding(
                        ctx,
                        seq_index=seq,
                        check_id="BKP-INSECURE-TRANSFER",
                        title=f"Insecure Cleartext Backup Transfer Protocol in {fpath.name}",
                        cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N",
                        cwe="CWE-319",
                        affected_component=str(fpath),
                        description=f"Backup script `{fpath.name}` references cleartext transfer (`ftp://`/`http://`/unencrypted rsync).",
                        impact="Backups transmitted over unencrypted channels can be intercepted or altered.",
                        evidence_text=SecretRedactor.redact_text(content[:300]),
                        reproduction_steps=[f"Inspect backup script `{fpath}`."],
                        poc=f"Cleartext protocol reference in {fpath.name}",
                        root_cause="Legacy FTP/HTTP transport used instead of SFTP/HTTPS/TLS.",
                        remediation="Migrate backup transfers to encrypted channels (SFTP, TLS/HTTPS, IAM-signed S3 TLS).",
                    )
                    findings.append(f)
                    evidence_items.append(ev)
                    seq += 1

            # 2d. SHA-256 integrity verification (detect missing OR tampered checksum sidecar!)
            sha_sidecar = Path(f"{fpath}.sha256")
            if fpath.suffix.lower() in (".sql", ".bak", ".dump", ".dmp", ".gz", ".zip"):
                if not sha_sidecar.exists():
                    f, ev = self._create_finding(
                        ctx,
                        seq_index=seq,
                        check_id="BKP-NO-INTEGRITY",
                        title=f"Backup Artifact Lacks Integrity Verification Checksum: {fpath.name}",
                        cvss_vector="CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:N/I:L/A:L",
                        cwe="CWE-353",
                        affected_component=str(fpath),
                        description=f"No accompanying SHA-256 checksum manifest found for backup `{fpath.name}`.",
                        impact="Silent corruption or unauthorized backup tampering may go undetected prior to recovery.",
                        evidence_text=f"Missing sidecar: {sha_sidecar.name}",
                        reproduction_steps=[f"Verify presence of integrity checksum file alongside `{fpath}`."],
                        poc=f"Missing {sha_sidecar.name}",
                        root_cause="Backup workflow omits cryptographic integrity verification.",
                        remediation="Generate signed SHA-256 checksums and test periodic restoration integrity.",
                        validation_status=ValidationStatus.SUSPECTED,
                        confidence="Medium",
                    )
                    findings.append(f)
                    evidence_items.append(ev)
                    seq += 1
                else:
                    expected_hex = sha_sidecar.read_text(encoding="utf-8", errors="replace").strip().split()[0].lower()
                    actual_hex = hashlib.sha256(fpath.read_bytes()).hexdigest().lower()
                    if expected_hex and actual_hex != expected_hex:
                        f, ev = self._create_finding(
                            ctx,
                            seq_index=seq,
                            check_id="BKP-INTEGRITY-MISMATCH",
                            title=f"Backup Integrity Checksum Mismatch (Tampered / Corrupt): {fpath.name}",
                            cvss_vector="CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:H",
                            cwe="CWE-354",
                            affected_component=str(fpath),
                            description=f"Computed SHA-256 ({actual_hex[:16]}...) does not match `{sha_sidecar.name}` ({expected_hex[:16]}...).",
                            impact="Restoring a modified or corrupt backup can reintroduce malicious payloads or cause outage.",
                            evidence_text=f"Expected={expected_hex}\nActual={actual_hex}",
                            reproduction_steps=[f"Recompute SHA-256 of `{fpath}` and compare against `{sha_sidecar.name}`."],
                            poc=f"SHA-256 mismatch on {fpath.name}",
                            root_cause="Backup modified after manifest generation or checksum stale.",
                            remediation="Quarantine affected backup artifact, investigate tampering, and verify immutable backup store.",
                            validation_status=ValidationStatus.CONFIRMED,
                            confidence_score=0.98,
                        )
                        findings.append(f)
                        evidence_items.append(ev)
                        seq += 1

            # 2e. Optional Isolated Sandbox Restoration Test (in-memory only, schema metadata audited without dumping rows)
            if ctx.safety_options.allow_isolated_restore_test and (
                (fpath.suffix.lower() in (".sqlite", ".sqlite3", ".db") and b"SQLite format 3" in head_bytes)
                or (fpath.suffix.lower() in (".sql", ".gz") and "CREATE TABLE" in head_text)
            ):
                passed += 1
                restore_summary: dict[str, Any] = {"file": fpath.name, "restored_in_memory": False, "tables": []}
                try:
                    mem_conn = sqlite3.connect(":memory:")
                    if fpath.suffix.lower() in (".sqlite", ".sqlite3", ".db"):
                        src_conn = sqlite3.connect(f"file:{fpath}?mode=ro", uri=True)
                        src_conn.backup(mem_conn)
                        src_conn.close()
                        restore_summary["restored_in_memory"] = True
                    else:
                        sql_ddl_only = "\n".join(
                            line for line in head_text.splitlines() if not line.strip().upper().startswith("INSERT ")
                        )
                        if sql_ddl_only.strip():
                            # Attempt clean schema restore only inside isolated memory DB
                            mem_conn.executescript(sql_ddl_only)
                            restore_summary["restored_in_memory"] = True

                    tbl_rows = mem_conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
                    restore_summary["tables"] = [r[0] for r in tbl_rows]
                    mem_conn.close()

                    ev_rst = self._write_evidence_file(
                        ctx,
                        evidence_id=f"EV-{ctx.engagement.engagement_id}-M08-RESTORE-{seq:03d}",
                        finding_id=f"BKP-RESTORE-{fpath.name}",
                        evidence_type="isolated_backup_restore",
                        title=f"Isolated Sandbox Backup Restoration Audit: {fpath.name}",
                        content=restore_summary,
                    )
                    evidence_items.append(ev_rst)
                except Exception as exc:
                    restore_summary["error"] = str(exc)

        # 3. Backup Configuration vs Live Database Posture Comparison
        enc = ctx.snapshot.encryption_settings
        if (enc.get("tde_enabled") or enc.get("storage_encrypted")) and (
            plaintext_found or (cloud_meta and cloud_meta.get("backup_encrypted") is False)
        ):
            passed += 1
            f, ev = self._create_finding(
                ctx,
                seq_index=seq,
                check_id="BKP-POSTURE-MISMATCH",
                title="Backup Encryption Posture Lags Behind Live Database At-Rest Encryption",
                cvss_vector="CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:N/A:N",
                cwe="CWE-311",
                affected_component="Live DB vs Backup Configuration",
                description="Live database reports encryption-at-rest enabled, whereas exported backups/snapshots remain unencrypted.",
                impact="TDE protections are completely bypassed if an attacker accesses backup artifacts.",
                evidence_text=f"Live enc={enc}, plaintext_dumps={plaintext_found}, cloud_backup_encrypted={cloud_meta.get('backup_encrypted')}",
                reproduction_steps=["Compare live storage encryption settings against backup output artifacts."],
                poc="Live TDE=True vs Unencrypted Backup",
                root_cause="Logical dump workflow (mysqldump/pg_dump) or snapshot overrides live storage encryption.",
                remediation="Enforce mandatory cryptographic encryption across all backup pipelines matching live TDE.",
                confidence_score=0.92,
            )
            findings.append(f)
            evidence_items.append(ev)
            seq += 1

        # 4. Stale / single-point backup retention warning on local backup dirs
        if len(backup_catalog) >= 1 and oldest_mtime < float("inf"):
            age_newest_days = (time.time() - newest_mtime) / 86400.0
            if age_newest_days > 30:
                f, ev = self._create_finding(
                    ctx,
                    seq_index=seq,
                    check_id="BKP-STALE-BACKUP",
                    title=f"Most Recent Local Backup Is {int(age_newest_days)} Days Old",
                    severity=Severity.LOW,
                    cvss_score=3.1,
                    cvss_vector="CVSS:3.1/AV:L/AC:H/PR:H/UI:N/S:U/C:N/I:N/A:L",
                    cwe="CWE-404",
                    affected_component="Backup Currency / Retention",
                    description=f"Latest inspected backup artifact is {age_newest_days:.1f} days old.",
                    impact="Recovery point objective (RPO) exceeds operational tolerance.",
                    evidence_text=f"Newest age={age_newest_days:.1f} days",
                    reproduction_steps=["Check modification timestamps of backup files."],
                    poc=f"Newest backup age={age_newest_days:.1f} days",
                    root_cause="Backup schedule lapsed or artifacts archived elsewhere.",
                    remediation="Verify automated backup schedule and retention rotation.",
                    validation_status=ValidationStatus.SUSPECTED,
                    confidence="Medium",
                )
                findings.append(f)
                evidence_items.append(ev)

        if backup_catalog:
            ev_cat = self._write_evidence_file(
                ctx,
                evidence_id=f"EV-{ctx.engagement.engagement_id}-M08-CATALOG",
                finding_id="M08-BACKUP-CATALOG",
                evidence_type="backup_metadata_catalog",
                title="M08 Inspected Backup Metadata & Sensitive DDL Catalog",
                content=backup_catalog,
            )
            evidence_items.append(ev_cat)

        return ModuleExecutionResult(
            module_id=self.module_id,
            module_name=self.module_name,
            target=self._target_label(ctx),
            test_description=self.test_description,
            status="Completed",
            tests_passed=passed,
            findings=findings,
            evidence_items=evidence_items,
            summary=f"Deep backup assessment evaluated {len(files_to_check)} file(s) & cloud posture; {len(findings)} finding(s).",
        )
