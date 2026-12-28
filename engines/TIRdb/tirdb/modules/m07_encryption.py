"""M7: Database Encryption & Data Protection Coverage Assessment Engine."""

from __future__ import annotations

from ..core.models import ModuleExecutionResult, ValidationStatus
from .base import AssessmentContext, BaseSecurityModule


class EncryptionDataProtectionModule(BaseSecurityModule):
    module_id = "M07"
    module_key = "encryption"
    module_name = "Database Encryption & Data Protection"
    test_description = (
        "Assess TLS, TLS certificate validation, TDE storage encryption, column-level encryption, backup encryption, "
        "key management, and overall Encryption Coverage across Protected / Not Protected / Cannot Verify."
    )

    def execute(self, ctx: AssessmentContext) -> ModuleExecutionResult:
        return self._run_timed(ctx, self._execute_impl)

    def _execute_impl(self, ctx: AssessmentContext) -> ModuleExecutionResult:
        ctx.safety_guard.check_active()
        engine = (ctx.snapshot.engine or ctx.target.database_type).lower()
        tls = ctx.snapshot.tls_info
        enc = ctx.snapshot.encryption_settings
        cfg = ctx.snapshot.configuration

        findings = []
        evidence_items = []
        passed = 0
        seq = 1

        # Coverage tracking across all 7 Recommendation E controls
        coverage: dict[str, str] = {
            "TLS": "Cannot Verify",
            "TLS Certificate": "Cannot Verify",
            "TDE": "Cannot Verify",
            "Column Encryption": "Cannot Verify",
            "Backup Encryption": "Cannot Verify",
            "Key Management": "Cannot Verify",
            "Overall Data Coverage": "Cannot Verify",
        }

        # 1. Data-in-Transit: TLS & TLS Certificate validation
        if engine != "sqlite" and ctx.target.host not in ("config-only", "cloud-metadata"):
            passed += 1
            if not tls.supported:
                coverage["TLS"] = "Not Protected"
                coverage["TLS Certificate"] = "Not Protected"
                f, ev = self._create_finding(
                    ctx,
                    seq_index=seq,
                    check_id="ENC-TLS-DISABLED",
                    title=f"Database Transport Encryption (TLS/SSL) Disabled on {engine.upper()}",
                    cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N",
                    cvss4_vector="CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N",
                    cwe="CWE-319",
                    affected_component=f"{ctx.target.host}:{ctx.target.port or ctx.snapshot.port} TLS Listener",
                    description=f"TLS/SSL negotiation failed or is unsupported ({tls.error or 'not advertised'}). Database traffic and credentials traverse in cleartext.",
                    impact="On-path attackers can sniff credentials, queries, and sensitive query results.",
                    evidence_text=f"TLS supported={tls.supported}; error={tls.error}",
                    reproduction_steps=[f"Attempt TLS handshake against {self._target_label(ctx)}."],
                    poc=f"TLS unsupported: {tls.error}",
                    root_cause="Server certificate/TLS listener not configured on database daemon.",
                    remediation="Provision trusted TLS certificates and mandate TLS (`require_secure_transport=ON` / `ssl=on` / `Force Encryption`).",
                    confidence_score=0.95,
                )
                findings.append(f)
                evidence_items.append(ev)
                seq += 1
            else:
                tls_issues: list[str] = []
                cert_issues: list[str] = []
                if tls.is_weak_protocol:
                    tls_issues.append(
                        f"Deprecated TLS protocol supported: {tls.accepted_weak_protocols or [tls.protocol_version]}"
                    )
                if tls.is_weak_cipher:
                    tls_issues.append(
                        f"Weak cipher suite accepted: {tls.accepted_weak_ciphers or [tls.cipher_name]} ({tls.cipher_bits}-bit)"
                    )
                if tls.cert_expired:
                    cert_issues.append(f"Expired server certificate (notAfter={tls.cert_not_after})")
                if tls.cert_self_signed:
                    cert_issues.append("Self-signed TLS certificate in use (susceptible to MITM without pinning)")
                if not tls.hostname_matches:
                    cert_issues.append(f"Certificate SAN/CN does not match target hostname '{ctx.target.host}'")

                if engine in ("mysql", "mariadb") and str(cfg.get("require_secure_transport", "OFF")).upper() == "OFF":
                    tls_issues.append("require_secure_transport=OFF (unencrypted fallback permitted)")
                elif engine == "mssql" and str(cfg.get("force_encryption", 0)) in ("0", "False", "OFF"):
                    tls_issues.append("MSSQL Force Encryption is disabled (unencrypted fallback permitted)")

                coverage["TLS"] = "Misconfigured / Partial" if tls_issues else "Protected"
                coverage["TLS Certificate"] = "Misconfigured / Partial" if cert_issues else "Protected"

                all_tls_issues = tls_issues + cert_issues
                if all_tls_issues:
                    f, ev = self._create_finding(
                        ctx,
                        seq_index=seq,
                        check_id="ENC-TLS-MISCONFIGURED",
                        title=f"TLS Enabled but Weakly Configured / Not Enforced on {engine.upper()}",
                        cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N",
                        cwe="CWE-326" if (tls.is_weak_cipher or tls.is_weak_protocol) else "CWE-295",
                        affected_component=f"TLS Config ({tls.protocol_version} / {tls.cipher_name})",
                        description=(
                            "Encryption in transit is enabled on the server, but misconfigurations weaken or bypass protection: "
                            + "; ".join(all_tls_issues)
                        ),
                        impact="Downgrade attacks, weak cipher decryption, or unencrypted fallback connections weaken confidentiality.",
                        evidence_text="\n".join(all_tls_issues) + f"\nProtocol={tls.protocol_version}, Cipher={tls.cipher_name}, Bits={tls.cipher_bits}",
                        reproduction_steps=["Inspect TLS handshake cipher suite, certificate chain, and server enforcement flags."],
                        poc="; ".join(all_tls_issues),
                        root_cause="Permissive TLS cipher/protocol suite, self-signed/expired cert, or optional TLS enforcement.",
                        remediation="Enforce TLS 1.2+/1.3 with AEAD ciphers (GCM/CHACHA20), CA-signed certs, and mandatory TLS connections.",
                        confidence_score=0.92,
                    )
                    findings.append(f)
                    evidence_items.append(ev)
                    seq += 1
        elif engine == "sqlite":
            coverage["TLS"] = "Protected"  # Local embedded file (not network transport)
            coverage["TLS Certificate"] = "Protected"

        # 2. Storage TDE Encryption at Rest & Key Management
        passed += 1
        if engine == "sqlite" and cfg.get("plaintext_header"):
            coverage["TDE"] = "Not Protected"
            coverage["Key Management"] = "Not Protected"
            f, ev = self._create_finding(
                ctx,
                seq_index=seq,
                check_id="ENC-SQLITE-PLAINTEXT",
                title="SQLite Database Stored Unencrypted in Plaintext Format",
                cvss_vector="CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
                cwe="CWE-312",
                affected_component=ctx.target.sqlite_path or ctx.snapshot.database_name,
                description="SQLite header begins with standard plaintext `SQLite format 3` signature; database pages are unencrypted at rest.",
                impact="Anyone obtaining the file (or backup/device image) can read all stored tables directly.",
                evidence_text=f"Header='SQLite format 3'; sensitive_columns_count={len(ctx.snapshot.sensitive_columns)}",
                reproduction_steps=["Inspect the first 16 bytes of the SQLite database file."],
                poc="Magic bytes: SQLite format 3\\x00",
                root_cause="Standard SQLite storage used without SQLCipher or filesystem/OS volume encryption.",
                remediation="Use SQLCipher / SEE transparent encryption or enforce full-disk/application-level field encryption.",
                confidence_score=0.98,
            )
            findings.append(f)
            evidence_items.append(ev)
            seq += 1

        if engine in ("aws_rds", "azure_sql", "gcp_cloud_sql") and enc.get("storage_encrypted") is False:
            coverage["TDE"] = "Not Protected"
            coverage["Key Management"] = "Not Protected"
            f, ev = self._create_finding(
                ctx,
                seq_index=seq,
                check_id="ENC-CLOUD-STORAGE-UNENC",
                title=f"Cloud Database Storage Encryption Disabled ({engine})",
                cvss_vector="CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:U/C:H/I:N/A:N",
                cwe="CWE-311",
                affected_component="Cloud Storage / KMS Configuration",
                description="Cloud metadata indicates at-rest storage encryption is disabled.",
                impact="Snapshots and underlying storage volumes lack KMS/CMK encryption at rest.",
                evidence_text=str(enc),
                reproduction_steps=["Inspect cloud database instance encryption attribute."],
                poc=str(enc),
                root_cause="Database provisioned without KMS encryption at rest.",
                remediation="Enable KMS/TDE encryption at rest and re-encrypt snapshots.",
            )
            findings.append(f)
            evidence_items.append(ev)
            seq += 1
        elif enc.get("tde_enabled") or enc.get("storage_encrypted"):
            coverage["TDE"] = "Protected"
            if ctx.target.cloud_metadata.get("kms_key_id") or cfg.get("keyring_plugin") or str(cfg.get("oracle_tde_wallet_status", "")).upper() == "OPEN":
                coverage["Key Management"] = "Protected"
            else:
                coverage["Key Management"] = "Cannot Verify"

        # Oracle Wallet / MSSQL TDE specific checks
        tde_dbs = cfg.get("tde_databases", [])
        if engine == "mssql" and isinstance(tde_dbs, list) and tde_dbs:
            if any(d.get("state", 0) != 3 for d in tde_dbs):
                coverage["TDE"] = "Not Protected" if all(d.get("state", 0) != 3 for d in tde_dbs) else "Misconfigured / Partial"
                unenc_tde = [d["db"] for d in tde_dbs if d.get("state", 0) != 3]
                f, ev = self._create_finding(
                    ctx,
                    seq_index=seq,
                    check_id="ENC-MSSQL-TDE-DISABLED",
                    title="MSSQL Transparent Data Encryption (TDE) Not Active on Database(s)",
                    cvss_vector="CVSS:3.1/AV:L/AC:H/PR:H/UI:N/S:U/C:H/I:N/A:N",
                    cwe="CWE-311",
                    affected_component=", ".join(unenc_tde[:10]),
                    description=f"MSSQL databases lack active TDE encryption_state=3: {tde_dbs}.",
                    impact="Data files (.mdf/.ldf) and unencrypted backups could disclose data if media is exposed.",
                    evidence_text=str(tde_dbs),
                    reproduction_steps=["Query `sys.dm_database_encryption_keys`."],
                    poc=str(unenc_tde[:5]),
                    root_cause="Database encryption key not enabled or wallet inactive.",
                    remediation="Create database master key, TDE certificate, and `ALTER DATABASE ... SET ENCRYPTION ON`.",
                )
                findings.append(f)
                evidence_items.append(ev)
                seq += 1
            else:
                coverage["TDE"] = "Protected"
        elif engine == "oracle" and str(cfg.get("oracle_tde_wallet_status", "")).upper() in ("CLOSED", "NOT_AVAILABLE"):
            coverage["TDE"] = "Not Protected"
            coverage["Key Management"] = "Not Protected"
            f, ev = self._create_finding(
                ctx,
                seq_index=seq,
                check_id="ENC-ORACLE-WALLET-INACTIVE",
                title=f"Oracle TDE Keystore Wallet Status: {cfg.get('oracle_tde_wallet_status')}",
                cvss_vector="CVSS:3.1/AV:L/AC:H/PR:H/UI:N/S:U/C:H/I:N/A:N",
                cwe="CWE-320",
                affected_component="V$ENCRYPTION_WALLET",
                description="Oracle TDE encryption wallet is closed or unavailable.",
                impact="Tablespace/column TDE protection is not configured or operational.",
                evidence_text=f"V$ENCRYPTION_WALLET status={cfg.get('oracle_tde_wallet_status')}",
                reproduction_steps=["Query `SELECT STATUS FROM V$ENCRYPTION_WALLET`."],
                poc=str(cfg.get("oracle_tde_wallet_status")),
                root_cause="Oracle wallet keystore unconfigured.",
                remediation="Configure Oracle TDE keystore and encrypt sensitive tablespaces.",
            )
            findings.append(f)
            evidence_items.append(ev)
            seq += 1

        # 3. Column-Level Encryption & Backup Encryption correlation
        at_rest_ok = bool(enc.get("at_rest_encrypted") or enc.get("tde_enabled") or enc.get("storage_encrypted"))
        col_enc_ok = bool(enc.get("column_encryption") or cfg.get("always_encrypted_columns") or any("pgcrypto" in str(e.get("name", "")).lower() for e in ctx.snapshot.procedures_and_extensions))
        if ctx.snapshot.sensitive_columns:
            passed += 1
            coverage["Column Encryption"] = "Protected" if col_enc_ok else "Not Protected"
            if not at_rest_ok:
                coverage["TDE"] = "Not Protected" if coverage["TDE"] == "Cannot Verify" else coverage["TDE"]
                col_summary = [
                    f"{c.get('schema')}.{c.get('table')}.{c.get('column')}"
                    for c in ctx.snapshot.sensitive_columns[:20]
                ]
                f, ev = self._create_finding(
                    ctx,
                    seq_index=seq,
                    check_id="ENC-SENSITIVE-AT-REST",
                    title="Sensitive Data Columns Detected Without Verified At-Rest / Column Encryption",
                    cvss_vector="CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:N/A:N",
                    cwe="CWE-311",
                    affected_component=", ".join(col_summary[:5]),
                    description=(
                        f"Metadata inspection found {len(ctx.snapshot.sensitive_columns)} sensitive column(s) "
                        "(e.g., password/token/PII/payment fields) while TDE/at-rest encryption was not verified active."
                    ),
                    impact="Exposure of storage files, backups, or DB dumps reveals sensitive personal or credential data.",
                    evidence_text="Sensitive columns (schema metadata only): " + ", ".join(col_summary),
                    reproduction_steps=["Inspect schema metadata and verify TDE / column-level encryption configuration."],
                    poc=f"Columns: {', '.join(col_summary[:5])}",
                    root_cause="Database lacks TDE or application-level column encryption for sensitive attributes.",
                    remediation="Enable TDE/KMS storage encryption and apply strong hashing (Argon2id/bcrypt) or envelope encryption to sensitive columns.",
                    validation_status=ValidationStatus.SUSPECTED,
                    confidence="Medium",
                )
                findings.append(f)
                evidence_items.append(ev)
                seq += 1

        if ctx.target.cloud_metadata:
            bkp_enc = ctx.target.cloud_metadata.get("backup_encrypted")
            if bkp_enc is True:
                coverage["Backup Encryption"] = "Protected"
            elif bkp_enc is False:
                coverage["Backup Encryption"] = "Not Protected"

        # 4. Overall Encryption Coverage Assessment (TDE enabled does NOT auto-pass overall coverage!)
        passed += 1
        unprotected = [k for k, v in coverage.items() if k != "Overall Data Coverage" and v in ("Not Protected", "Misconfigured / Partial")]
        unverified = [k for k, v in coverage.items() if k != "Overall Data Coverage" and v == "Cannot Verify"]
        protected_list = [k for k, v in coverage.items() if k != "Overall Data Coverage" and v == "Protected"]

        if unprotected:
            coverage["Overall Data Coverage"] = "Misconfigured / Partial" if protected_list else "Not Protected"
        elif unverified:
            coverage["Overall Data Coverage"] = "Misconfigured / Partial" if protected_list else "Cannot Verify"
        else:
            coverage["Overall Data Coverage"] = "Protected"

        # Emit ENC-COVERAGE-GAP explicitly when TDE is enabled OR mixed protections leave sensitive data exposed/unverified
        if coverage["TDE"] == "Protected" and unprotected:
            f, ev = self._create_finding(
                ctx,
                seq_index=seq,
                check_id="ENC-COVERAGE-GAP",
                title="Incomplete Encryption Coverage Despite TDE Enabled",
                cvss_vector="CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:N/A:N",
                cwe="CWE-311",
                affected_component="Encryption Coverage Matrix",
                description=(
                    f"Storage-level TDE is active, but Encryption Coverage Assessment identified unprotected/weak controls: "
                    f"{unprotected}. Protected: {protected_list}; Cannot Verify: {unverified}."
                ),
                impact="TDE protects physical disk blocks while backups, TLS transport, keys, or sensitive columns remain exposed to DBAs/network/dump leaks.",
                evidence_text=f"Coverage Matrix: {coverage}",
                reproduction_steps=["Evaluate all 7 encryption controls rather than relying on TDE status alone."],
                poc=f"TDE=Protected, Unprotected={unprotected}",
                root_cause="TDE enabled in isolation without column encryption, backup encryption, key management, or strict TLS.",
                remediation=f"Remediate remaining encryption gaps ({', '.join(unprotected)}) and verify unverified controls.",
                validation_status=ValidationStatus.CONFIRMED,
                confidence="High",
                confidence_score=0.92,
                evidence_payload={"encryption_coverage": coverage},
            )
            findings.append(f)
            evidence_items.append(ev)
            seq += 1
        else:
            ev_matrix = self._write_evidence_file(
                ctx,
                evidence_id=f"EV-{ctx.engagement.engagement_id}-M07-COVERAGE-{seq:03d}",
                finding_id="M07-COVERAGE-MATRIX",
                evidence_type="encryption_coverage",
                title="M07 Encryption Coverage Assessment Matrix",
                content={"encryption_coverage": coverage},
            )
            evidence_items.append(ev_matrix)

        return ModuleExecutionResult(
            module_id=self.module_id,
            module_name=self.module_name,
            target=self._target_label(ctx),
            test_description=self.test_description,
            status="Completed",
            tests_passed=passed,
            findings=findings,
            evidence_items=evidence_items,
            summary=(
                f"Encryption coverage assessment: Overall={coverage['Overall Data Coverage']}, "
                f"Protected={protected_list}, Unprotected={unprotected}, Unverified={unverified}."
            ),
        )
