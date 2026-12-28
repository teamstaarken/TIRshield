"""M9: Comprehensive 10-Control Database Audit Logging, Monitoring & Time Sync Module."""

from __future__ import annotations

import os
import platform
import re
import stat
from datetime import datetime, timezone
from pathlib import Path

from ..core.models import ModuleExecutionResult, Severity, ValidationStatus
from ..core.secrets import SecretRedactor
from .base import AssessmentContext, BaseSecurityModule

_SENSITIVE_LOG_RE = re.compile(r"(?i)(password|passwd|pwd|secret|token|bearer|credit_card|aadhaar)\s*[:=]\s*\S+")


class AuditLoggingModule(BaseSecurityModule):
    module_id = "M09"
    module_key = "audit"
    module_name = "Database Audit Logging & Monitoring"
    test_description = (
        "Assess all 10 audit & monitoring controls: policy completeness, admin queries, sensitive object access, "
        "failed logins, privilege changes, tamper protection, retention, log ACLs, alerting, and time sync."
    )

    def execute(self, ctx: AssessmentContext) -> ModuleExecutionResult:
        return self._run_timed(ctx, self._execute_impl)

    def _execute_impl(self, ctx: AssessmentContext) -> ModuleExecutionResult:
        ctx.safety_guard.check_active()
        engine = (ctx.snapshot.engine or ctx.target.database_type).lower()
        aud = ctx.snapshot.audit_settings
        log_paths = [Path(p) for p in ctx.target.log_paths if p]

        findings = []
        evidence_items = []
        passed = 0
        skipped = 0
        skip_reasons: list[str] = []
        seq = 1

        scorecard: dict[str, str] = {
            "policy_completeness": "Unverified",
            "admin_query_monitoring": "Unverified",
            "sensitive_object_access": "Unverified",
            "failed_login_monitoring": "Unverified",
            "privilege_mod_monitoring": "Unverified",
            "log_tamper_protection": "Unverified",
            "log_retention": "Unverified",
            "log_access_acl": "Unverified",
            "alerting_configuration": "Unverified",
            "time_synchronization": "Unverified",
        }

        # 1. Engine-specific audit policy completeness + core monitoring checks
        if engine in ("mysql", "mariadb"):
            passed += 1
            plugins = aud.get("audit_plugins", [])
            has_audit_plugin = any("audit" in str(p.get("name", "")).lower() and str(p.get("status", "")).upper() == "ACTIVE" for p in plugins)
            gen_log = str(aud.get("general_log", "OFF")).upper()
            if not has_audit_plugin and gen_log != "ON":
                scorecard["policy_completeness"] = "Fail"
                scorecard["failed_login_monitoring"] = "Fail"
                scorecard["privilege_mod_monitoring"] = "Fail"
                scorecard["admin_query_monitoring"] = "Fail"
                f, ev = self._create_finding(
                    ctx,
                    seq_index=seq,
                    check_id="AUD-MYSQL-DISABLED",
                    title="MySQL/MariaDB Audit Logging Plugin Disabled",
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
                    cwe="CWE-778",
                    affected_component="Audit Plugin / general_log",
                    description="Neither an active audit plugin nor general query logging is enabled; failed logins, privilege changes, and queries are not audited.",
                    impact="Security incidents, brute-force attempts, and unauthorized queries cannot be reconstructed forensically.",
                    evidence_text=f"audit_plugins={plugins}, general_log={gen_log}",
                    reproduction_steps=["Query information_schema.PLUGINS and SHOW VARIABLES LIKE 'general_log'."],
                    poc="No active audit plugin",
                    root_cause="Database deployed with default logging settings without audit plugin activation.",
                    remediation="Enable enterprise/MariaDB/McAfee/Percona audit logging for logins, DDL, DCL, and privilege events.",
                )
                findings.append(f)
                evidence_items.append(ev)
                seq += 1
            else:
                scorecard["policy_completeness"] = "Pass"
                scorecard["failed_login_monitoring"] = "Pass" if has_audit_plugin else "Partial"
                scorecard["privilege_mod_monitoring"] = "Pass" if has_audit_plugin else "Partial"
                scorecard["admin_query_monitoring"] = "Pass"

        elif engine == "postgresql":
            passed += 1
            missing_pg = []
            log_conn = str(aud.get("log_connections", "off")).lower() == "on"
            log_disc = str(aud.get("log_disconnections", "off")).lower() == "on"
            log_stmt = str(aud.get("log_statement", "none")).lower()
            has_pgaudit = bool(aud.get("pgaudit"))

            scorecard["failed_login_monitoring"] = "Pass" if log_conn else "Fail"
            scorecard["privilege_mod_monitoring"] = "Pass" if (log_stmt in ("ddl", "mod", "all") or has_pgaudit) else "Fail"
            scorecard["admin_query_monitoring"] = "Pass" if (log_stmt in ("all", "ddl") or has_pgaudit) else "Fail"
            scorecard["sensitive_object_access"] = "Pass" if (has_pgaudit or log_stmt == "all") else "Fail"

            if not log_conn:
                missing_pg.append("log_connections=off")
            if not log_disc:
                missing_pg.append("log_disconnections=off")
            if log_stmt == "none" and not has_pgaudit:
                missing_pg.append("log_statement=none & pgaudit absent")
            if missing_pg:
                scorecard["policy_completeness"] = "Fail"
                f, ev = self._create_finding(
                    ctx,
                    seq_index=seq,
                    check_id="AUD-PG-GAPS",
                    title="PostgreSQL Security Audit Logging Incomplete or Disabled",
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
                    cwe="CWE-778",
                    affected_component="postgresql.conf / pgaudit",
                    description=f"Security-relevant PostgreSQL events are not logged: {', '.join(missing_pg)}.",
                    impact="Authentication, DDL/role changes, and suspicious queries go unrecorded.",
                    evidence_text=f"Audit settings: {aud}",
                    reproduction_steps=["Inspect `SHOW log_connections; SHOW log_disconnections; SHOW log_statement; SHOW shared_preload_libraries;`."],
                    poc=", ".join(missing_pg),
                    root_cause="Default PostgreSQL logging omits connection and DDL/role audit parameters.",
                    remediation="Enable `log_connections = on`, `log_disconnections = on`, `log_statement = 'ddl'`, and deploy `pgaudit`.",
                )
                findings.append(f)
                evidence_items.append(ev)
                seq += 1
            else:
                scorecard["policy_completeness"] = "Pass"

        elif engine == "mssql":
            passed += 1
            audits = aud.get("server_audits", [])
            if not any(a.get("enabled") for a in audits):
                scorecard["policy_completeness"] = "Fail"
                f, ev = self._create_finding(
                    ctx,
                    seq_index=seq,
                    check_id="AUD-MSSQL-NONE",
                    title="No Enabled SQL Server Audits Found",
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
                    cwe="CWE-778",
                    affected_component="sys.server_audits",
                    description="No active `sys.server_audits` audit specifications were detected.",
                    impact="Failed logins, role changes, and administrative actions lack centralized audit trails.",
                    evidence_text=f"server_audits={audits}",
                    reproduction_steps=["Query `SELECT name, is_state_enabled FROM sys.server_audits`."],
                    poc="0 enabled server audits",
                    root_cause="SQL Server Audit not configured on instance.",
                    remediation="Create and enable Server Audit & Server Audit Specifications covering failed/successful logins and role changes.",
                )
                findings.append(f)
                evidence_items.append(ev)
                seq += 1
            else:
                scorecard["policy_completeness"] = "Pass"

        elif engine == "oracle" and str(aud.get("audit_trail", "")).upper() in ("NONE", "FALSE"):
            passed += 1
            scorecard["policy_completeness"] = "Fail"
            f, ev = self._create_finding(
                ctx,
                seq_index=seq,
                check_id="AUD-ORACLE-DISABLED",
                title="Oracle Database Audit Trail Disabled (AUDIT_TRAIL=NONE)",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
                cwe="CWE-778",
                affected_component="V$PARAMETER[audit_trail]",
                description="Oracle `audit_trail` parameter is disabled (`NONE`), omitting login and privilege auditing.",
                impact="Unauthorized database activity and failed login attempts are not captured.",
                evidence_text=f"audit_trail={aud.get('audit_trail')}",
                reproduction_steps=["Inspect `V$PARAMETER WHERE NAME='audit_trail'`."],
                poc=f"AUDIT_TRAIL={aud.get('audit_trail')}",
                root_cause="Oracle audit_trail not enabled.",
                remediation="Enable Unified Auditing or set `AUDIT_TRAIL=DB,EXTENDED` / `OS` with SIEM forwarding.",
            )
            findings.append(f)
            evidence_items.append(ev)
            seq += 1

        elif engine == "mongodb" and not aud.get("auditLog") and ctx.target.host not in ("config-only", "cloud-metadata"):
            passed += 1
            scorecard["policy_completeness"] = "Fail"
            f, ev = self._create_finding(
                ctx,
                seq_index=seq,
                check_id="AUD-MONGO-NO-AUDITLOG",
                title="MongoDB Audit Logging Configuration Not Detected",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
                cwe="CWE-778",
                affected_component="mongod.conf[auditLog]",
                description="MongoDB `auditLog` configuration was not detected in server options or mongod.conf.",
                impact="Authentication failures, role modifications, and collection access lack audit records.",
                evidence_text=f"auditLog={aud.get('auditLog')}",
                reproduction_steps=["Inspect `mongod.conf` / `getCmdLineOpts` for `auditLog`."],
                poc="auditLog absent",
                root_cause="Audit subsystem not enabled or Community Edition without external audit wrapper.",
                remediation="Configure MongoDB `auditLog` (Enterprise/Percona) or stream security logs to SIEM.",
            )
            findings.append(f)
            evidence_items.append(ev)
            seq += 1

        elif engine == "sqlite":
            passed += 1
            scorecard["policy_completeness"] = "Fail"
            f, ev = self._create_finding(
                ctx,
                seq_index=seq,
                check_id="AUD-SQLITE-NO-AUDIT",
                title="SQLite Lacks Native Database Audit Logging",
                cvss_vector="CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N",
                cwe="CWE-778",
                affected_component=ctx.target.sqlite_path or "SQLite",
                description="Embedded SQLite provides no native authentication or query audit trail; application-level logging is required.",
                impact="Direct file access or data tampering cannot be audited at the database engine layer.",
                evidence_text="SQLite native_audit_logging=False",
                reproduction_steps=["Verify embedded engine limitations."],
                poc="SQLite has no native audit log",
                root_cause="Embedded file database design.",
                remediation="Implement tamper-evident application/OS audit logging around all SQLite access or migrate sensitive workloads to a server RDBMS.",
            )
            findings.append(f)
            evidence_items.append(ev)
            seq += 1

        # 2. Log file tampering, access restrictions & sensitive credential exposure
        if log_paths:
            for lp in log_paths:
                ctx.safety_guard.assert_target_in_scope(str(lp))
                if not lp.exists() or not lp.is_file():
                    continue
                passed += 1
                if platform.system() != "Windows":
                    mode = os.stat(lp).st_mode
                    scorecard["log_tamper_protection"] = "Fail" if (mode & stat.S_IWOTH) else "Pass"
                    scorecard["log_access_acl"] = "Fail" if (mode & stat.S_IROTH) else "Pass"
                    if mode & stat.S_IWOTH:
                        f, ev = self._create_finding(
                            ctx,
                            seq_index=seq,
                            check_id="AUD-LOG-TAMPER",
                            title=f"Database Log File Is World-Writable: {lp.name}",
                            cvss_vector="CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
                            cwe="CWE-732",
                            affected_component=str(lp),
                            description=f"Database log file '{lp.name}' grants write permissions to unprivileged users.",
                            impact="Local users could erase or falsify audit trails.",
                            evidence_text=f"Mode={oct(stat.S_IMODE(mode))}",
                            reproduction_steps=[f"Inspect permissions on `{lp}`."],
                            poc=str(lp),
                            root_cause="Weak file permissions on database log directory.",
                            remediation="Restrict log file permissions to service & SIEM collector accounts only and ship logs off-host.",
                        )
                        findings.append(f)
                        evidence_items.append(ev)
                        seq += 1

                text = lp.read_text(encoding="utf-8", errors="replace")[:65536]
                leaks = [
                    f"Line {idx}: {SecretRedactor.redact_text(line.strip())}"
                    for idx, line in enumerate(text.splitlines(), 1)
                    if _SENSITIVE_LOG_RE.search(line)
                ]
                if leaks:
                    f, ev = self._create_finding(
                        ctx,
                        seq_index=seq,
                        check_id="AUD-LOG-SENSITIVE-EXPOSURE",
                        title=f"Sensitive Credentials or PII Exposed in Database Log: {lp.name}",
                        cvss_vector="CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
                        cwe="CWE-532",
                        affected_component=str(lp),
                        description=f"Database log `{lp.name}` recorded lines matching sensitive credentials/tokens/PII.",
                        impact="Log readers or SIEM analysts gain access to plaintext credentials or sensitive customer attributes.",
                        evidence_text="\n".join(leaks[:10]) + "\n(Secrets redacted in report)",
                        reproduction_steps=[f"Inspect approved log file `{lp}` for password/token patterns."],
                        poc=f"{len(leaks)} sensitive log entries detected (redacted).",
                        root_cause="Verbose query logging recording raw authentication or sensitive parameters.",
                        remediation="Mask sensitive fields in logs, disable plaintext password logging, and rotate exposed credentials.",
                    )
                    findings.append(f)
                    evidence_items.append(ev)
                    seq += 1
        elif engine not in ("mysql", "mariadb", "postgresql", "mssql", "sqlite"):
            skipped += 1
            skip_reasons.append("Log file permission/leakage inspection skipped (no --log-path supplied).")

        # 3. Governance controls across enterprise engines: Retention, Alerting, Time Sync & Monitoring Coverage
        if engine != "sqlite" and ctx.target.host not in ("config-only", "cloud-metadata"):
            passed += 1
            ret_days = aud.get("retention_days") or ctx.target.cloud_metadata.get("log_retention_days")
            siem = aud.get("siem_forwarding") or aud.get("alerting_enabled")
            scorecard["log_retention"] = "Pass" if (ret_days is not None and int(ret_days) >= 90) else ("Fail" if ret_days is not None else "Unverified")
            scorecard["alerting_configuration"] = "Pass" if siem else "Fail"

            # Time Synchronization evaluation (DB server UTC timestamp vs scanner UTC OR explicit ntp_synced flag)
            ntp_synced = aud.get("ntp_synced")
            srv_time_raw = aud.get("server_time_utc") or ctx.snapshot.configuration.get("server_time_utc")
            drift_sec: float | None = None
            if srv_time_raw:
                try:
                    srv_dt = datetime.fromisoformat(str(srv_time_raw).replace("Z", "+00:00"))
                    drift_sec = abs((datetime.now(timezone.utc) - srv_dt).total_seconds())
                except Exception:
                    drift_sec = None

            if ntp_synced is False or (drift_sec is not None and drift_sec > 5.0):
                scorecard["time_synchronization"] = "Fail"
                f, ev = self._create_finding(
                    ctx,
                    seq_index=seq,
                    check_id="AUD-TIME-SYNC-DRIFT",
                    title="Database Time Synchronization Drift / Unsynced Clock Detected",
                    severity=Severity.LOW,
                    cvss_score=3.1,
                    cvss_vector="CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:U/C:N/I:L/A:N",
                    cwe="CWE-778",
                    affected_component="System Clock / NTP Sync",
                    description=f"Database server clock shows NTP sync failure or drift ({drift_sec}s; ntp_synced={ntp_synced}).",
                    impact="Skewed audit timestamps undermine cross-system forensic timeline correlation.",
                    evidence_text=f"server_time_utc={srv_time_raw}, drift_sec={drift_sec}, ntp_synced={ntp_synced}",
                    reproduction_steps=["Compare DB server UTC timestamp against reference NTP UTC time."],
                    poc=f"Clock drift={drift_sec}s, ntp_synced={ntp_synced}",
                    root_cause="NTP/Chrony/w32tm time synchronization unconfigured or drifting.",
                    remediation="Synchronize all database servers and SIEM collectors to an authoritative NTP source in UTC.",
                    confidence_score=0.88,
                )
                findings.append(f)
                evidence_items.append(ev)
                seq += 1
            elif ntp_synced is True or (drift_sec is not None and drift_sec <= 5.0):
                scorecard["time_synchronization"] = "Pass"

            gov_gaps = [
                f"{k}={v}"
                for k, v in scorecard.items()
                if k in ("sensitive_object_access", "log_retention", "alerting_configuration") and v == "Fail"
            ]
            if gov_gaps:
                f, ev = self._create_finding(
                    ctx,
                    seq_index=seq,
                    check_id="AUD-MONITORING-GAPS",
                    title="Database Audit Retention, Alerting, or Sensitive Object Monitoring Gaps",
                    severity=Severity.MEDIUM,
                    cvss_score=4.3,
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N",
                    cwe="CWE-778",
                    affected_component="SIEM Alerting, Log Retention & Object Auditing",
                    description=f"Expanded audit controls identified gaps: {', '.join(gov_gaps)}.",
                    impact="Failed logins, sensitive table reads, or privilege escalations lack timely detection or 90-day retention.",
                    evidence_text=f"10-Control Audit Scorecard: {scorecard}",
                    reproduction_steps=["Evaluate 10-control audit scorecard covering policy, alerting, retention, and object monitoring."],
                    poc=", ".join(gov_gaps),
                    root_cause="Database audit logs lack SIEM alerting forwarding, sufficient retention, or sensitive object read specs.",
                    remediation="Forward database audit logs to SIEM with real-time alerts for privilege/login anomalies and 90-365 day immutable retention.",
                    validation_status=ValidationStatus.SUSPECTED,
                    confidence="Medium",
                    confidence_score=0.72,
                    evidence_payload={"audit_scorecard": scorecard},
                )
                findings.append(f)
                evidence_items.append(ev)

        ev_sc = self._write_evidence_file(
            ctx,
            evidence_id=f"EV-{ctx.engagement.engagement_id}-M09-SCORECARD",
            finding_id="M09-AUDIT-SCORECARD",
            evidence_type="audit_10_control_scorecard",
            title="M09 10-Control Audit & Monitoring Scorecard",
            content=scorecard,
        )
        evidence_items.append(ev_sc)

        return ModuleExecutionResult(
            module_id=self.module_id,
            module_name=self.module_name,
            target=self._target_label(ctx),
            test_description=self.test_description,
            status="Completed" if passed or not skipped else "Skipped",
            tests_passed=passed,
            tests_skipped=skipped,
            skip_reasons=skip_reasons,
            findings=findings,
            evidence_items=evidence_items,
            summary=f"Audit & 10-control monitoring review completed ({passed} checks, {len(findings)} finding(s)).",
        )
