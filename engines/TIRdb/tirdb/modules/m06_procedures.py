"""M6: Stored Procedures, Functions & Database-to-OS Security module."""

from __future__ import annotations

from ..core.models import ModuleExecutionResult
from .base import AssessmentContext, BaseSecurityModule

_UNTRUSTED_PG_EXTS = {"plpythonu", "plpython3u", "plperlu", "pltclu", "adminpack"}
_RISKY_TRIGGER_SQL_TOKENS = ("load_extension", "attach database", "xp_cmdshell", "utl_http", "utl_file", "execute immediate")


class ProceduresOSSecurityModule(BaseSecurityModule):
    module_id = "M06"
    module_key = "procedures"
    module_name = "Stored Procedures, Functions & Database-to-OS Security"
    test_description = (
        "Assess risky stored procedures, triggers, unsafe dynamic SQL, dangerous extensions, "
        "UDFs, FILE access, xp_cmdshell/CLR, and DB-to-OS command execution surfaces."
    )

    def execute(self, ctx: AssessmentContext) -> ModuleExecutionResult:
        return self._run_timed(ctx, self._execute_impl)

    def _execute_impl(self, ctx: AssessmentContext) -> ModuleExecutionResult:
        ctx.safety_guard.check_active()
        engine = (ctx.snapshot.engine or ctx.target.database_type).lower()
        cfg = ctx.snapshot.configuration
        procs = ctx.snapshot.procedures_and_extensions

        if not cfg and not procs:
            return ModuleExecutionResult(
                module_id=self.module_id,
                module_name=self.module_name,
                target=self._target_label(ctx),
                test_description=self.test_description,
                status="Skipped",
                tests_passed=0,
                tests_skipped=1,
                skip_reasons=[
                    "Stored procedure & DB-to-OS configuration checks require authenticated catalog access or config evidence."
                ],
                summary="Skipped: no configuration or procedure metadata collected.",
            )

        findings = []
        evidence_items = []
        passed = 0
        seq = 1

        # MySQL / MariaDB: local_infile, secure_file_priv, UDFs
        if engine in ("mysql", "mariadb"):
            passed += 1
            local_infile = str(cfg.get("local_infile", "")).upper()
            secure_file_priv = cfg.get("secure_file_priv")
            udfs = [p for p in procs if p.get("kind") == "udf"]
            if local_infile in ("ON", "1", "TRUE"):
                f, ev = self._create_finding(
                    ctx,
                    seq_index=seq,
                    check_id="PROC-MYSQL-LOCAL-INFILE",
                    title="MySQL/MariaDB 'local_infile' Enabled",
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
                    cwe="CWE-200",
                    affected_component="local_infile=ON",
                    description="The `local_infile` variable is enabled, allowing malicious servers/clients to trigger arbitrary client file reads.",
                    impact="Can leak sensitive local files from database clients connecting to untrusted servers.",
                    evidence_text=f"local_infile={local_infile}",
                    reproduction_steps=["Check `SHOW VARIABLES LIKE 'local_infile'` or my.cnf."],
                    poc="local_infile = ON",
                    root_cause="Default or permissive local_infile configuration.",
                    remediation="Set `local_infile = OFF` in my.cnf and disable client-side local infile.",
                )
                findings.append(f)
                evidence_items.append(ev)
                seq += 1

            if secure_file_priv is not None and str(secure_file_priv).strip() == "":
                f, ev = self._create_finding(
                    ctx,
                    seq_index=seq,
                    check_id="PROC-MYSQL-SECURE-FILE-PRIV",
                    title="MySQL/MariaDB 'secure_file_priv' Unrestricted (Empty)",
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:N",
                    cwe="CWE-73",
                    affected_component="secure_file_priv=''",
                    description="`secure_file_priv` is empty, removing directory constraints on LOAD_FILE and INTO OUTFILE.",
                    impact="Users with FILE privilege can read/write arbitrary files accessible to the OS daemon user.",
                    evidence_text="secure_file_priv=''",
                    reproduction_steps=["Inspect `SHOW VARIABLES LIKE 'secure_file_priv'`."],
                    poc="secure_file_priv = ''",
                    root_cause="secure_file_priv not scoped to a dedicated import/export directory or NULL.",
                    remediation="Set `secure_file_priv = NULL` (or a dedicated isolated directory) in my.cnf.",
                )
                findings.append(f)
                evidence_items.append(ev)
                seq += 1

            if udfs:
                f, ev = self._create_finding(
                    ctx,
                    seq_index=seq,
                    check_id="PROC-MYSQL-UDFS",
                    title="Custom User-Defined Functions (UDFs) Loaded in MySQL/MariaDB",
                    cvss_vector="CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:C/C:H/I:H/A:H",
                    cwe="CWE-94",
                    affected_component=", ".join(str(u.get("name")) for u in udfs),
                    description=f"Custom native shared-library UDFs detected in mysql.func: {udfs}.",
                    impact="Malicious or unsafe UDF libraries provide direct OS command execution from SQL.",
                    evidence_text=str(udfs),
                    reproduction_steps=["Query `SELECT name, dl, type FROM mysql.func`."],
                    poc=str(udfs[0]),
                    root_cause="Native C/C++ UDF library installed in plugin_dir.",
                    remediation="Audit and remove unauthorized UDFs and make plugin_dir read-only.",
                )
                findings.append(f)
                evidence_items.append(ev)
                seq += 1

        # PostgreSQL: untrusted PL extensions & SECURITY DEFINER
        if engine == "postgresql":
            passed += 1
            bad_exts = [p for p in procs if p.get("kind") == "extension" and str(p.get("name", "")).lower() in _UNTRUSTED_PG_EXTS]
            if bad_exts:
                f, ev = self._create_finding(
                    ctx,
                    seq_index=seq,
                    check_id="PROC-PG-UNTRUSTED-EXT",
                    title="Dangerous / Untrusted PostgreSQL Procedural Extensions Enabled",
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H",
                    cwe="CWE-250",
                    affected_component=", ".join(str(x["name"]) for x in bad_exts),
                    description=f"Untrusted OS-capable extensions installed: {[x['name'] for x in bad_exts]}.",
                    impact="Allows database functions to execute arbitrary operating system commands.",
                    evidence_text=str(bad_exts),
                    reproduction_steps=["Query `SELECT extname, extversion FROM pg_extension`."],
                    poc=str(bad_exts),
                    root_cause="Untrusted procedural language extensions left installed.",
                    remediation="Drop unused untrusted extensions (`DROP EXTENSION ...`) and restrict superuser access.",
                )
                findings.append(f)
                evidence_items.append(ev)
                seq += 1

        # MSSQL: xp_cmdshell, Ole Automation, CLR, Ad Hoc Distributed Queries
        if engine == "mssql":
            passed += 1
            for dangerous_opt, desc in (
                ("xp_cmdshell", "Direct Windows OS command shell execution from T-SQL"),
                ("Ole Automation Procedures", "COM/OLE object instantiation allowing filesystem & OS process execution"),
                ("clr enabled", "Arbitrary .NET CLR assembly execution inside SQL Server"),
                ("Ad Hoc Distributed Queries", "OPENROWSET / OPENDATASOURCE arbitrary remote access"),
            ):
                if str(cfg.get(dangerous_opt, 0)) in ("1", "true", "True", "ON"):
                    f, ev = self._create_finding(
                        ctx,
                        seq_index=seq,
                        check_id=f"PROC-MSSQL-{dangerous_opt.upper().replace(' ', '_')}",
                        title=f"Dangerous MSSQL Surface Area Option Enabled: {dangerous_opt}",
                        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H",
                        cwe="CWE-250",
                        affected_component=f"sys.configurations[{dangerous_opt}]",
                        description=f"`{dangerous_opt}` is enabled (`1`): {desc}.",
                        impact="Allows privileged attackers or SQLi payloads to pivot directly from SQL Server to the OS.",
                        evidence_text=f"{dangerous_opt}=1",
                        reproduction_steps=[f"Check `sys.configurations` for `{dangerous_opt}`."],
                        poc=f"{dangerous_opt} = 1",
                        root_cause="High-risk extended execution configuration enabled.",
                        remediation=f"Disable `{dangerous_opt}` via `sp_configure '{dangerous_opt}', 0; RECONFIGURE;`.",
                    )
                    findings.append(f)
                    evidence_items.append(ev)
                    seq += 1

        # Oracle: PUBLIC grants to UTL_FILE/UTL_HTTP/DBMS_SCHEDULER
        if engine == "oracle":
            passed += 1
            pub_pkgs = [p for p in procs if p.get("kind") == "oracle_public_package"]
            if pub_pkgs:
                f, ev = self._create_finding(
                    ctx,
                    seq_index=seq,
                    check_id="PROC-ORACLE-PUBLIC-PKGS",
                    title="High-Risk Oracle Packages Granted to PUBLIC",
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N",
                    cwe="CWE-269",
                    affected_component=", ".join(str(p.get("name")) for p in pub_pkgs),
                    description=f"Dangerous Oracle built-in packages accessible to PUBLIC: {[p['name'] for p in pub_pkgs]}.",
                    impact="Low-privileged database accounts can read/write OS files or make outbound network requests.",
                    evidence_text=str(pub_pkgs),
                    reproduction_steps=["Query `DBA_TAB_PRIVS WHERE GRANTEE='PUBLIC'`."],
                    poc=str(pub_pkgs),
                    root_cause="Default Oracle PUBLIC execute grants not hardened per CIS Oracle Benchmark.",
                    remediation="Revoke EXECUTE on UTL_FILE, UTL_HTTP, UTL_TCP, UTL_INADDR from PUBLIC.",
                )
                findings.append(f)
                evidence_items.append(ev)
                seq += 1

        # Generic triggers & unsafe dynamic SQL across all engines
        passed += 1
        risky_triggers = [
            p for p in procs
            if p.get("kind") == "trigger"
            and any(tok in str(p.get("sql", "")).lower() for tok in _RISKY_TRIGGER_SQL_TOKENS)
        ]
        if risky_triggers:
            f, ev = self._create_finding(
                ctx,
                seq_index=seq,
                check_id="PROC-RISKY-TRIGGERS",
                title="Database Triggers Contain High-Risk Dynamic or External Statements",
                cvss_vector="CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
                cwe="CWE-94",
                affected_component=", ".join(str(t.get("name")) for t in risky_triggers),
                description=f"Triggers reference external/dynamic SQL primitives: {risky_triggers}.",
                impact="Malicious triggers execute implicitly on DML events, risking privilege abuse or persistence.",
                evidence_text=str(risky_triggers),
                reproduction_steps=["Inspect trigger DDL definitions in database schema."],
                poc=str(risky_triggers[0]),
                root_cause="Unreviewed trigger logic invoking extension/file/dynamic SQL operations.",
                remediation="Review trigger definitions and remove unnecessary dynamic or external invocations.",
                injection_layer="Database-level",
                confidence_score=0.85,
            )
            findings.append(f)
            evidence_items.append(ev)
            seq += 1

        # Static stored-procedure dynamic SQL injection audit (ROUTINE_DEFINITION / pg_proc.prosrc / sys.sql_modules / ALL_SOURCE)
        import re

        dyn_sql_re = re.compile(r"(?i)(?:EXECUTE\s+IMMEDIATE|PREPARE\s+\w+\s+FROM|EXEC\s*\(\s*@|sp_executesql.*?\+|EXECUTE\s+.*?\|\|)")
        unsafe_routines = [
            p
            for p in procs
            if p.get("kind") == "routine" and p.get("sql") and dyn_sql_re.search(str(p.get("sql", "")))
        ]
        if unsafe_routines:
            f, ev = self._create_finding(
                ctx,
                seq_index=seq,
                check_id="PROC-UNSAFE-DYNAMIC-SQL",
                title="Stored Procedures / Functions Construct Unsafe Dynamic SQL (Database-Level)",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
                cwe="CWE-89",
                affected_component=", ".join(str(r.get("name")) for r in unsafe_routines[:10]),
                description=(
                    f"Stored routine definitions contain concatenated dynamic SQL (`EXECUTE IMMEDIATE`/`PREPARE`/`EXEC`): "
                    f"{[r.get('name') for r in unsafe_routines[:10]]}."
                ),
                impact="Stored procedure parameters reaching dynamic SQL allow second-order or privileged database-level SQL injection.",
                evidence_text=str([{"name": r.get("name"), "snippet": str(r.get("sql", ""))[:200]} for r in unsafe_routines[:5]]),
                reproduction_steps=["Inspect routine definitions in `information_schema.ROUTINES` / `pg_proc` / `sys.sql_modules`."],
                poc=str(unsafe_routines[0].get("name")),
                root_cause="Dynamic SQL built via string concatenation inside stored procedures.",
                remediation="Use parameterized `USING` / `sp_executesql` bind parameters or static SQL inside routines.",
                injection_layer="Database-level",
                confidence_score=0.90,
            )
            findings.append(f)
            evidence_items.append(ev)

        return ModuleExecutionResult(
            module_id=self.module_id,
            module_name=self.module_name,
            target=self._target_label(ctx),
            test_description=self.test_description,
            status="Completed",
            tests_passed=passed,
            findings=findings,
            evidence_items=evidence_items,
            summary=f"Stored procedures & DB-to-OS assessment completed ({passed} checks, {len(findings)} finding(s)).",
        )
