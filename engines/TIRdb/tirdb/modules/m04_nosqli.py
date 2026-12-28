"""M4: Dedicated NoSQL Injection & Security Testing module (MongoDB wire/config/app + Redis/ES extensible)."""

from __future__ import annotations

from pathlib import Path
from urllib.parse import urlparse

import httpx
import yaml

from ..core.models import ModuleExecutionResult, ValidationStatus
from .base import AssessmentContext, BaseSecurityModule

_NOSQL_PAYLOADS_PATH = Path(__file__).resolve().parent.parent / "data" / "payloads" / "nosqli_payloads.yaml"


class NoSQLSecurityModule(BaseSecurityModule):
    module_id = "M04"
    module_key = "nosqli"
    module_name = "NoSQL Injection & Security Testing"
    test_description = (
        "Dedicated NoSQL security testing: MongoDB operator/JSON/$where injection, auth bypass, "
        "unauthenticated exposure, bindIp/authorization config, and Redis/Elasticsearch checks."
    )

    def execute(self, ctx: AssessmentContext) -> ModuleExecutionResult:
        return self._run_timed(ctx, self._execute_impl)

    def _execute_impl(self, ctx: AssessmentContext) -> ModuleExecutionResult:
        ctx.safety_guard.check_active()
        catalog = yaml.safe_load(_NOSQL_PAYLOADS_PATH.read_text(encoding="utf-8"))
        engine = (ctx.snapshot.engine or ctx.target.database_type).lower()

        findings = []
        evidence_items = []
        passed = 0
        skipped = 0
        skip_reasons: list[str] = []
        seq = 1

        # 1. MongoDB / NoSQL daemon configuration & live Redis / Elasticsearch checks
        if engine in ("mongodb", "redis", "elasticsearch", "cassandra"):
            passed += 1
            cfg = ctx.snapshot.configuration
            net_cfg = cfg.get("net", {}) if isinstance(cfg.get("net"), dict) else {}
            bind_ip = str(net_cfg.get("bindIp", cfg.get("bindIp", "")))
            auth_setting = str(cfg.get("authorization", "")).lower()
            js_enabled = cfg.get("javascriptEnabled")

            # Live Redis safe command & ACL probes
            if engine == "redis" and ctx.target.host not in ("config-only", "cloud-metadata"):
                try:
                    redis_resp = ctx.connector._send_resp("CONFIG", "GET", "requirepass")  # type: ignore[attr-defined]
                    passed += 1
                    if "requirepass" in redis_resp and "NOAUTH" not in redis_resp:
                        f, ev = self._create_finding(
                            ctx,
                            seq_index=seq,
                            check_id="NOSQL-REDIS-CONFIG-EXPOSED",
                            title="Redis Permits Unauthenticated Administrative CONFIG Commands",
                            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                            cwe="CWE-306",
                            affected_component=f"Redis RESP {ctx.target.host}:{ctx.target.port or 6379}",
                            description="Unauthenticated Redis client executed `CONFIG GET requirepass` directly.",
                            impact="Attackers can reconfigure dir/dbfilename for SSH/cron persistence or read all keys.",
                            evidence_text=redis_resp[:300],
                            reproduction_steps=["Send `CONFIG GET requirepass` over Redis RESP."],
                            poc="CONFIG GET requirepass",
                            root_cause="Redis running without `requirepass` / ACL enforcement.",
                            remediation="Configure strong Redis ACLs (`requirepass` / `rename-command CONFIG \"\"`) and bind internally.",
                        )
                        findings.append(f)
                        evidence_items.append(ev)
                        seq += 1
                except Exception:
                    pass

            # Live Elasticsearch / OpenSearch index & search probes
            if engine == "elasticsearch" and ctx.target.host not in ("config-only", "cloud-metadata"):
                try:
                    scheme = "https" if ctx.target.use_tls else "http"
                    es_url = f"{scheme}://{ctx.target.host}:{ctx.target.port or 9200}"
                    r_cat = httpx.get(f"{es_url}/_cat/indices?format=json", timeout=ctx.safety_options.query_timeout_sec, verify=False)
                    passed += 1
                    if r_cat.status_code == 200 and r_cat.text.strip().startswith("["):
                        f, ev = self._create_finding(
                            ctx,
                            seq_index=seq,
                            check_id="NOSQL-ES-INDICES-EXPOSED",
                            title="Elasticsearch / OpenSearch Indices Exposed Without Authentication",
                            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
                            cwe="CWE-306",
                            affected_component=f"{es_url}/_cat/indices",
                            description="Elasticsearch REST endpoint returned index catalog without credentials.",
                            impact="Allows unauthenticated index enumeration and document search.",
                            evidence_text=r_cat.text[:300],
                            reproduction_steps=[f"GET `{es_url}/_cat/indices?format=json`."],
                            poc=f"GET {es_url}/_cat/indices?format=json",
                            root_cause="Elasticsearch security plugin / RBAC disabled.",
                            remediation="Enable X-Pack/OpenSearch security plugin, TLS, and RBAC authentication.",
                        )
                        findings.append(f)
                        evidence_items.append(ev)
                        seq += 1
                except Exception:
                    pass

            if bind_ip in ("0.0.0.0", "::", "0.0.0.0,::"):
                f, ev = self._create_finding(
                    ctx,
                    seq_index=seq,
                    check_id="NOSQL-BIND-ALL",
                    title=f"{engine.upper()} Configured to Bind on All Network Interfaces ({bind_ip})",
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                    cwe="CWE-668",
                    affected_component="net.bindIp",
                    description=f"Database daemon binds on `{bind_ip}`, exposing the instance across all network interfaces.",
                    impact="Increases attack surface for unauthorized network connections and pre-auth exploits.",
                    evidence_text=f"bindIp={bind_ip}",
                    reproduction_steps=["Inspect mongod.conf / getCmdLineOpts net.bindIp setting."],
                    poc=f"net.bindIp = {bind_ip}",
                    root_cause="Wildcard interface binding left enabled in daemon configuration.",
                    remediation="Bind strictly to localhost or dedicated private management VLAN interfaces.",
                )
                findings.append(f)
                evidence_items.append(ev)
                seq += 1

            if auth_setting == "disabled" or ctx.snapshot.auth_info.anonymous_allowed:
                f, ev = self._create_finding(
                    ctx,
                    seq_index=seq,
                    check_id="NOSQL-UNAUTH-INSTANCE",
                    title=f"Exposed Unauthenticated {engine.upper()} Instance",
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    cwe="CWE-306",
                    affected_component="Database Access Control",
                    description=(
                        f"{engine.upper()} permits unauthenticated administrative/database operations "
                        f"(exposed DBs: {cfg.get('exposed_databases', [])})."
                    ),
                    impact="Unauthenticated users can read, modify, or drop entire collections/indices.",
                    evidence_text=f"authorization={auth_setting or 'disabled'}; exposed_databases={cfg.get('exposed_databases', [])}",
                    reproduction_steps=[f"Connect to {self._target_label(ctx)} and run unauthenticated listDatabases / INFO."],
                    poc=f"Unauthenticated {engine.upper()} query succeeded",
                    root_cause="security.authorization not enabled in NoSQL configuration.",
                    remediation="Enable authentication/authorization (SCRAM-SHA-256 / ACL) and require TLS.",
                )
                findings.append(f)
                evidence_items.append(ev)
                seq += 1

            if engine == "mongodb" and js_enabled is True:
                f, ev = self._create_finding(
                    ctx,
                    seq_index=seq,
                    check_id="NOSQL-JS-ENABLED",
                    title="MongoDB Server-Side JavaScript Execution Enabled",
                    cvss_vector="CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:L/A:N",
                    cwe="CWE-94",
                    affected_component="security.javascriptEnabled",
                    description="Server-side JavaScript (`$where`, `mapReduce`) is enabled on MongoDB.",
                    impact="Enables `$where` NoSQL JavaScript injection vectors and server-side DoS.",
                    evidence_text="javascriptEnabled=true",
                    reproduction_steps=["Run MongoDB `getParameter: {javascriptEnabled: 1}`."],
                    poc="javascriptEnabled: true",
                    root_cause="Server-side JavaScript execution not disabled when unneeded.",
                    remediation="Set `security.javascriptEnabled: false` in mongod.conf.",
                )
                findings.append(f)
                evidence_items.append(ev)
                seq += 1

        # 2. Dedicated Application / API NoSQL Injection Testing
        endpoints = list(ctx.target.application_endpoints)
        if not endpoints and engine not in ("mongodb", "redis", "elasticsearch", "cassandra"):
            skipped += 1
            skip_reasons.append(
                f"NoSQL daemon/endpoint testing not applicable for SQL engine '{engine}' without NoSQL endpoints."
            )
        elif endpoints:
            mongo_rules = catalog.get("mongodb", {})
            with httpx.Client(timeout=ctx.safety_options.query_timeout_sec, follow_redirects=False, verify=False) as client:
                for raw_ep in endpoints:
                    ctx.safety_guard.assert_target_in_scope(raw_ep)
                    parsed = urlparse(raw_ep)

                    # Auth bypass via JSON operator objects ($ne, $regex, $gt)
                    for probe in mongo_rules.get("auth_bypass", []):
                        ctx.safety_guard.rate_limiter.acquire()
                        body = {
                            "username": probe["username_payload"],
                            "password": probe["password_payload"],
                        }
                        try:
                            r = client.post(raw_ep, json=body)
                            passed += 1
                            txt_low = r.text.lower()
                            if r.status_code == 200 and any(
                                tok in txt_low for tok in ("authenticated", "token", "logged_in", "user", "admin")
                            ) and "invalid" not in txt_low and "error" not in txt_low:
                                f, ev = self._create_finding(
                                    ctx,
                                    seq_index=seq,
                                    check_id="NOSQL-AUTH-BYPASS",
                                    title="NoSQL Operator Injection Authentication Bypass",
                                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                    cwe="CWE-943",
                                    affected_component=parsed.path or raw_ep,
                                    description=f"Endpoint `{raw_ep}` accepted JSON query operators (`$ne`/`$gt`/`$regex`) to bypass authentication.",
                                    impact="Attackers can authenticate as arbitrary or privileged users without knowing passwords.",
                                    evidence_text=f"POST {raw_ep} body={body} -> HTTP {r.status_code}: {r.text[:300]}",
                                    reproduction_steps=[f"POST JSON `{body}` to `{raw_ep}`."],
                                    poc=f"POST {raw_ep} with {probe['id']}",
                                    root_cause="Raw JSON request body passed unvalidated into NoSQL find/findOne filter.",
                                    remediation="Validate strict string types on input fields and reject `$`-prefixed dictionary keys.",
                                    validation_status=ValidationStatus.CONFIRMED,
                                )
                                findings.append(f)
                                evidence_items.append(ev)
                                seq += 1
                                break
                        except Exception:
                            pass

                    # Operator & $where injection probes on query/search endpoints
                    for probe in mongo_rules.get("operator_injection", []):
                        ctx.safety_guard.rate_limiter.acquire()
                        try:
                            r_base = client.post(raw_ep, json={"query": "__tirdb_nonexistent__", "username": "__tirdb_nonexistent__"})
                            ctx.safety_guard.rate_limiter.acquire()
                            r_op = client.post(raw_ep, json={"query": probe["json_payload"], "username": probe["json_payload"]})
                            passed += 2
                            if r_op.status_code == 200 and len(r_op.text) > len(r_base.text) + 20 and "invalid" not in r_op.text.lower():
                                f, ev = self._create_finding(
                                    ctx,
                                    seq_index=seq,
                                    check_id="NOSQL-OP-INJECTION",
                                    title="NoSQL Query Operator Injection in JSON Endpoint",
                                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                                    cwe="CWE-943",
                                    affected_component=parsed.path or raw_ep,
                                    description=f"NoSQL operator `{probe['json_payload']}` returned broader dataset than nonexistent baseline.",
                                    impact="Unauthorized data enumeration and collection disclosure via injected query operators.",
                                    evidence_text=f"Baseline len={len(r_base.text)}, Operator len={len(r_op.text)}: {r_op.text[:300]}",
                                    reproduction_steps=[f"POST JSON `{{\"username\": {probe['json_payload']}}}` to `{raw_ep}`."],
                                    poc=f"{probe['id']}: {probe['json_payload']}",
                                    root_cause="Application passes unvalidated JSON objects directly into database query filters.",
                                    remediation="Enforce strict schema typing (strings/ints only) and sanitize NoSQL operator keys (`$`).",
                                    validation_status=ValidationStatus.CONFIRMED,
                                )
                                findings.append(f)
                                evidence_items.append(ev)
                                seq += 1
                                break
                        except Exception:
                            pass

                    # GET query-string bracket operator injection (?username[$ne]=...)
                    try:
                        sep = "&" if "?" in raw_ep else "?"
                        r_qbase = client.get(f"{raw_ep}{sep}username=__tirdb_nonexistent__")
                        r_qop = client.get(f"{raw_ep}{sep}username[$ne]=__tirdb_nonexistent__")
                        passed += 2
                        if r_qop.status_code == 200 and len(r_qop.text) > len(r_qbase.text) + 10 and "invalid" not in r_qop.text.lower():
                            f, ev = self._create_finding(
                                ctx,
                                seq_index=seq,
                                check_id="NOSQL-QS-OPERATOR",
                                title="NoSQL Query-String Bracket Operator Injection",
                                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                                cwe="CWE-943",
                                affected_component=parsed.path or raw_ep,
                                description="Endpoint evaluated URL query-string `[$ne]` bracket operator to return broader data.",
                                impact="Attackers can inject NoSQL operators via GET query strings.",
                                evidence_text=f"Baseline={len(r_qbase.text)}, Bracket[$ne]={len(r_qop.text)}",
                                reproduction_steps=[f"GET `{raw_ep}{sep}username[$ne]=__tirdb_nonexistent__`."],
                                poc=f"GET {raw_ep}{sep}username[$ne]=__tirdb_nonexistent__",
                                root_cause="Query-string parser converts bracket parameters into nested NoSQL filter dicts.",
                                remediation="Validate query parameter types strictly as scalar strings.",
                                validation_status=ValidationStatus.CONFIRMED,
                            )
                            findings.append(f)
                            evidence_items.append(ev)
                            seq += 1
                    except Exception:
                        pass

                    for js_probe in mongo_rules.get("javascript_where", []):
                        if "true_payload" not in js_probe:
                            continue
                        ctx.safety_guard.rate_limiter.acquire()
                        try:
                            rt = client.post(raw_ep, json={"filter": js_probe["true_payload"]})
                            ctx.safety_guard.rate_limiter.acquire()
                            rf = client.post(raw_ep, json={"filter": js_probe["false_payload"]})
                            passed += 2
                            if rt.status_code == 200 and rt.text != rf.text and len(rt.text) > len(rf.text) + 15:
                                f, ev = self._create_finding(
                                    ctx,
                                    seq_index=seq,
                                    check_id="NOSQL-JS-WHERE",
                                    title="NoSQL $where JavaScript Evaluation Injection",
                                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
                                    cwe="CWE-943",
                                    affected_component=parsed.path or raw_ep,
                                    description="Endpoint evaluates user-supplied `$where` predicate differentially (`1==1` vs `1==2`).",
                                    impact="Attackers can evaluate arbitrary server-side JavaScript predicates against documents.",
                                    evidence_text=f"True len={len(rt.text)}, False len={len(rf.text)}",
                                    reproduction_steps=[f"Compare `$where: '1==1'` vs `$where: '1==2'` on `{raw_ep}`."],
                                    poc=str(js_probe["true_payload"]),
                                    root_cause="Server passes filter objects containing `$where` directly to NoSQL query engine.",
                                    remediation="Block `$where` and disable server-side JavaScript execution.",
                                    validation_status=ValidationStatus.CONFIRMED,
                                )
                                findings.append(f)
                                evidence_items.append(ev)
                                seq += 1
                                break
                        except Exception:
                            pass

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
            summary=f"NoSQL security testing completed ({passed} checks, {len(findings)} finding(s)).",
        )
