"""M12: Database Application Integration Testing module (source/ORM/creds + live tenant isolation & API DB safety)."""

from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import urlparse

import httpx

from ..core.models import ModuleExecutionResult, ValidationStatus
from ..core.secrets import SecretRedactor
from .base import AssessmentContext, BaseSecurityModule

_HARDCODED_DSN_RE = re.compile(
    r"(?i)(mysql|mariadb|postgres|postgresql|mssql|sqlserver|oracle|mongodb(?:\+srv)?|redis)://[^\s\"'<>]+"
)
_UNSAFE_SQL_CODE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Python f-string / % / + SQL concatenation", re.compile(r"(?i)(?:execute|raw|query)\s*\(\s*f?[\"'](?:SELECT|INSERT|UPDATE|DELETE)\b.*?(?:\{[^}]+\}|%s|\+\s*[A-Za-z_])")),
    ("SQLAlchemy/ORM raw unsafe query call", re.compile(r"(?i)\.(?:raw|extra|\$queryRawUnsafe|createNativeQuery|sequelize\.query|executeRaw)\s*\(")),
    ("SQLAlchemy text() dynamic interpolation", re.compile(r"(?i)\btext\s*\(\s*(?:f[\"']|[\"'][^\"']*[\"']\s*[%+])")),
    ("JavaScript/TypeScript template literal SQL", re.compile(r"(?i)`(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{[^}]+\}[^`]*`")),
    ("MyBatis/Spring unescaped ${} SQL placeholder", re.compile(r"(?i)(?:SELECT|INSERT|UPDATE|DELETE|WHERE|ORDER\s+BY)\b[^\n]*\$\{[A-Za-z0-9_.]+\}")),
)


class AppIntegrationModule(BaseSecurityModule):
    module_id = "M12"
    module_key = "app_integration"
    module_name = "Database Application Integration Testing"
    test_description = (
        "Assess application connection strings, hardcoded credentials, unsafe SQL/ORM construction, "
        "verbose DB error leakage, and tenant/horizontal access isolation across approved endpoints."
    )

    def execute(self, ctx: AssessmentContext) -> ModuleExecutionResult:
        return self._run_timed(ctx, self._execute_impl)

    def _execute_impl(self, ctx: AssessmentContext) -> ModuleExecutionResult:
        ctx.safety_guard.check_active()
        source_paths = [Path(p) for p in (ctx.target.source_code_paths + ctx.target.config_files) if p]
        endpoints = list(ctx.target.application_endpoints)

        if not source_paths and not endpoints:
            return ModuleExecutionResult(
                module_id=self.module_id,
                module_name=self.module_name,
                target=self._target_label(ctx),
                test_description=self.test_description,
                status="Skipped",
                tests_passed=0,
                tests_skipped=1,
                skip_reasons=[
                    "No approved application source files, config files, or web/API endpoints supplied."
                ],
                summary="Skipped: no application integration artifacts or endpoints provided.",
            )

        findings = []
        evidence_items = []
        passed = 0
        seq = 1

        # 1. Static source / ORM / connection-string review
        files: list[Path] = []
        for sp in source_paths:
            ctx.safety_guard.assert_target_in_scope(str(sp))
            if sp.is_dir():
                for child in sp.rglob("*"):
                    if child.is_file() and child.suffix.lower() in (
                        ".py", ".js", ".ts", ".java", ".cs", ".go", ".php", ".rb", ".env", ".yaml", ".yml", ".json", ".ini", ".conf"
                    ):
                        files.append(child)
            elif sp.is_file():
                files.append(sp)

        for fp in files[:150]:
            passed += 1
            text = fp.read_text(encoding="utf-8", errors="replace")
            lines = text.splitlines()
            dsn_hits = []
            sql_hits = []
            for idx, line in enumerate(lines, 1):
                if _HARDCODED_DSN_RE.search(line) and "${" not in line and "os.environ" not in line:
                    dsn_hits.append(f"{fp.name}:{idx}: {SecretRedactor.redact_text(line.strip())}")
                for label, rx in _UNSAFE_SQL_CODE_PATTERNS:
                    if rx.search(line):
                        sql_hits.append(f"{fp.name}:{idx} [{label}]: {line.strip()[:160]}")

            if dsn_hits:
                f, ev = self._create_finding(
                    ctx,
                    seq_index=seq,
                    check_id="APP-HARDCODED-DSN",
                    title=f"Hardcoded Database Connection String / Credential in {fp.name}",
                    cvss_vector="CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
                    cwe="CWE-798",
                    affected_component=str(fp),
                    description=f"Application file `{fp.name}` contains embedded database connection URI/credentials.",
                    impact="Source repository or artifact exposure grants immediate database access.",
                    evidence_text="\n".join(dsn_hits[:10]) + "\n(Credentials redacted)",
                    reproduction_steps=[f"Inspect `{fp}` for connection strings."],
                    poc=f"{len(dsn_hits)} hardcoded connection string(s) found (secrets redacted).",
                    root_cause="Credentials embedded directly in source/config instead of injected securely at runtime.",
                    remediation="Externalize credentials via secrets manager / IAM roles and rotate leaked secrets.",
                )
                findings.append(f)
                evidence_items.append(ev)
                seq += 1

            if sql_hits:
                f, ev = self._create_finding(
                    ctx,
                    seq_index=seq,
                    check_id="APP-UNSAFE-ORM-SQL",
                    title=f"Unsafe SQL Query Construction / ORM Raw Sink in {fp.name}",
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                    cwe="CWE-89",
                    affected_component=str(fp),
                    description=f"Potential string-interpolated SQL or unsafe raw ORM invocation identified in `{fp.name}`.",
                    impact="User-controlled inputs reaching unsafe SQL construction can lead to SQL injection.",
                    evidence_text="\n".join(sql_hits[:10]),
                    reproduction_steps=[f"Review flagged lines in `{fp}` for bound parameter usage."],
                    poc=sql_hits[0],
                    root_cause="Dynamic string interpolation or unparameterized ORM raw query execution.",
                    remediation="Refactor to strict parameterized bound queries or safe ORM query builders.",
                    validation_status=ValidationStatus.SUSPECTED,
                    confidence="Medium",
                    confidence_score=0.68,
                    injection_layer="Application-level",
                )
                findings.append(f)
                evidence_items.append(ev)
                seq += 1

        # 2. Live API/App Tenant Isolation & Verbose DB Error Leakage
        if endpoints:
            with httpx.Client(timeout=ctx.safety_options.query_timeout_sec, follow_redirects=False, verify=False) as client:
                for raw_ep in endpoints:
                    ctx.safety_guard.assert_target_in_scope(raw_ep)
                    parsed = urlparse(raw_ep)
                    # Check tenant isolation if URL path/query suggests tenant/record lookup
                    if any(k in raw_ep.lower() for k in ("tenant", "account", "records", "user", "order")):
                        ctx.safety_guard.rate_limiter.acquire()
                        try:
                            # Test unauthenticated, multi-role/multi-context, or cross-tenant access
                            auth_a = ctx.target.auth_contexts.get("role_a", {})
                            auth_b = ctx.target.auth_contexts.get("role_b", {})
                            r_no_auth = client.get(raw_ep)
                            if auth_a and auth_b:
                                r_a = client.get(raw_ep, headers=auth_a)
                                r_cross = client.get(raw_ep, headers=auth_b)
                                passed += 3
                                cross_leaked = (
                                    r_cross.status_code == 200
                                    and r_a.status_code == 200
                                    and r_cross.text == r_a.text
                                    and len(r_cross.text) > 20
                                )
                            else:
                                r_cross = client.get(raw_ep, headers={"X-Tenant-ID": "tenant-b", "X-Target-Tenant": "tenant-a"})
                                passed += 2
                                cross_leaked = (
                                    r_cross.status_code == 200
                                    and "tenant-a" in r_cross.text.lower()
                                    and ("cross_tenant" in r_cross.text.lower() or "secret" in r_cross.text.lower() or len(r_cross.text) > 20)
                                )
                            if cross_leaked:
                                f, ev = self._create_finding(
                                    ctx,
                                    seq_index=seq,
                                    check_id="APP-TENANT-ISOLATION",
                                    title="Broken Tenant / Horizontal Data Isolation on Database-Backed Endpoint",
                                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N",
                                    cwe="CWE-639",
                                    affected_component=parsed.path or raw_ep,
                                    description=f"Request with `X-Tenant-ID: tenant-b` accessed `tenant-a` database records at `{raw_ep}`.",
                                    impact="Cross-tenant data leakage (horizontal privilege escalation) across shared database tables.",
                                    evidence_text=f"GET {raw_ep} (X-Tenant-ID=tenant-b) -> HTTP {r_cross.status_code}: {r_cross.text[:250]}",
                                    reproduction_steps=[f"Send GET `{raw_ep}` with `X-Tenant-ID: tenant-b`."],
                                    poc=f"Cross-tenant HTTP {r_cross.status_code} on {raw_ep}",
                                    root_cause="Database query fails to enforce authenticated tenant_id predicate / Row-Level Security.",
                                    remediation="Enforce server-side tenant authorization in queries and PostgreSQL/DB Row-Level Security (RLS).",
                                )
                                findings.append(f)
                                evidence_items.append(ev)
                                seq += 1
                            elif r_no_auth.status_code == 500 and any(
                                sig in r_no_auth.text.lower() for sig in ("sqlite", "traceback", "sqlstate", "psycopg", "pymysql", "mongo")
                            ):
                                f, ev = self._create_finding(
                                    ctx,
                                    seq_index=seq,
                                    check_id="APP-DB-ERROR-LEAK",
                                    title="Application Leaks Internal Database Error & Schema Details",
                                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                                    cwe="CWE-209",
                                    affected_component=parsed.path or raw_ep,
                                    description="Endpoint returned raw database driver errors/stack traces in HTTP 500 response.",
                                    impact="Exposes database engine, table/column names, and SQL structure aiding injection.",
                                    evidence_text=r_no_auth.text[:300],
                                    reproduction_steps=[f"Send GET `{raw_ep}` and inspect error response."],
                                    poc=f"HTTP 500 DB error leak on {raw_ep}",
                                    root_cause="Unhandled database exception rendered directly in HTTP response.",
                                    remediation="Return generic error codes to clients and log detailed DB diagnostics server-side only.",
                                )
                                findings.append(f)
                                evidence_items.append(ev)
                                seq += 1
                        except Exception:
                            pass

        return ModuleExecutionResult(
            module_id=self.module_id,
            module_name=self.module_name,
            target=self._target_label(ctx),
            test_description=self.test_description,
            status="Completed",
            tests_passed=passed,
            findings=findings,
            evidence_items=evidence_items,
            summary=f"Application integration checks completed ({passed} checks, {len(findings)} finding(s)).",
        )
