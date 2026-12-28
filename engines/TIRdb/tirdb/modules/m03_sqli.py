"""M3: SQL Injection & Query Manipulation Validation Engine (9 categories, Confidence Scoring, WAF, Timing & Layer Separation)."""

from __future__ import annotations

import difflib
import re
import statistics
import time
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

import httpx
import yaml

from ..core.models import ModuleExecutionResult, Severity, ValidationStatus
from .base import AssessmentContext, BaseSecurityModule

_PAYLOADS_PATH = Path(__file__).resolve().parent.parent / "data" / "payloads" / "sqli_payloads.yaml"

ALL_SQLI_CATEGORIES = (
    "error_based",
    "union_based",
    "boolean_blind",
    "time_blind",
    "out_of_band",
    "second_order",
    "auth_bypass",
    "parameter_manipulation",
    "stored_procedure",
)

_WAF_SIGNATURES = (
    "cloudflare",
    "mod_security",
    "modsecurity",
    "aws waf",
    "imperva",
    "incapsula",
    "akamai",
    "sucuri",
    "request blocked",
    "request rejected",
    "web application firewall",
    "waf",
    "sql injection detected",
)

_ENGINE_ERROR_FINGERPRINTS: dict[str, tuple[str, ...]] = {
    "mysql": ("you have an error in your sql syntax", "check the manual that corresponds to your mysql", "mariadb server version"),
    "postgresql": ("pg_query", "unterminated quoted string at or near", "psycopg", "syntax error at or near"),
    "mssql": ("unclosed quotation mark after the character string", "microsoft ole db provider for sql server", "incorrect syntax near"),
    "oracle": ("ora-00933", "ora-01756", "quoted string not properly terminated"),
    "sqlite": ("sqlite_error", "sqlite3.operationalerror", "unrecognized token"),
}

_DB_DYNAMIC_SQL_RE = re.compile(
    r"(?i)(?:EXECUTE\s+IMMEDIATE|PREPARE\s+\w+\s+FROM|EXEC\s*\(\s*@|sp_executesql.*?\+|EXECUTE\s+.*?\|\|)"
)

_ORM_UNPARAMETERIZED_RE = re.compile(
    r"(?i)(?:execute|raw|query|createNativeQuery|\$queryRawUnsafe)\s*\(\s*(?:f[\"']|[\"'][^\"']*[\"']\s*(?:\+|%\s*\()|[^)]*\$\{)"
)

_NOISE_RE = re.compile(
    r"(?i)(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?|(?:csrf|nonce|token|req_id)=[0-9a-zA-Z_-]+)"
)


def _inject_url_param(url: str, param: str, value: str) -> str:
    parsed = urlparse(url)
    qs = parse_qs(parsed.query, keep_blank_values=True)
    qs[param] = [value]
    new_query = urlencode(qs, doseq=True)
    return urlunparse(parsed._replace(query=new_query))


def _normalize_body(text: str) -> str:
    return _NOISE_RE.sub("<NORM>", text or "").strip()


def _detect_waf(resp: httpx.Response, baseline_status: int) -> str | None:
    if baseline_status in (403, 406, 429):
        return None
    body_low = resp.text.lower()
    hdrs = " ".join(f"{k}:{v}" for k, v in resp.headers.items()).lower()
    matched = next((sig for sig in _WAF_SIGNATURES if sig in body_low or sig in hdrs), None)
    if resp.status_code in (403, 406, 429, 501) and (matched or "blocked" in body_low or "forbidden" in body_low or "not acceptable" in body_low):
        return matched or f"HTTP {resp.status_code} Security Filter Block"
    return None


def _identify_db_engine_from_error(body_low: str) -> str | None:
    for eng, sigs in _ENGINE_ERROR_FINGERPRINTS.items():
        if any(s in body_low for s in sigs):
            return eng
    return None


def _confidence_score(base: float, repeatable: bool, engine_specific: bool = False, waf_blocked: bool = False) -> tuple[float, ValidationStatus, str]:
    score = base + (0.04 if engine_specific else 0.0) - (0.35 if waf_blocked else 0.0)
    if not repeatable:
        score = min(score, 0.62)
    score = round(max(0.0, min(1.0, score)), 2)
    status = ValidationStatus.CONFIRMED if (repeatable and score >= 0.75 and not waf_blocked) else ValidationStatus.SUSPECTED
    conf_label = "High" if score >= 0.80 else ("Medium" if score >= 0.50 else "Low")
    return score, status, conf_label


class SQLInjectionModule(BaseSecurityModule):
    module_id = "M03"
    module_key = "sqli"
    module_name = "SQL Injection & Query Manipulation Testing"
    test_description = (
        "Assess Error-based, UNION, Boolean-blind, Time-blind, OOB, Second-order, Auth-bypass, Parameter manipulation, "
        "Stored-procedure dynamic SQL, ORM parameterization, WAF filtering, confidence scoring, and regression validation."
    )

    def execute(self, ctx: AssessmentContext) -> ModuleExecutionResult:
        return self._run_timed(ctx, self._execute_impl)

    def _execute_impl(self, ctx: AssessmentContext) -> ModuleExecutionResult:
        ctx.safety_guard.check_active()
        catalog = yaml.safe_load(_PAYLOADS_PATH.read_text(encoding="utf-8"))
        categories_data = catalog.get("categories", {})
        engine = (ctx.snapshot.engine or ctx.target.database_type or "common").lower()
        if engine in ("mongodb", "redis", "elasticsearch", "cassandra"):
            return ModuleExecutionResult(
                module_id=self.module_id,
                module_name=self.module_name,
                target=self._target_label(ctx),
                test_description=self.test_description,
                status="Skipped",
                tests_passed=0,
                tests_skipped=1,
                skip_reasons=[
                    f"SQL injection skipped for NoSQL database target '{engine}'; use M04 NoSQL Security Testing."
                ],
                summary=f"Skipped: SQLi not applicable to NoSQL target '{engine}'.",
            )
        selected_cats = ctx.safety_options.sqli_categories or list(ALL_SQLI_CATEGORIES)

        # Database-level SQLi check inside stored routines/triggers/views
        unsafe_db_routines = [
            p
            for p in ctx.snapshot.procedures_and_extensions
            if p.get("kind") in ("routine", "trigger")
            and p.get("sql")
            and _DB_DYNAMIC_SQL_RE.search(str(p.get("sql", "")))
        ]

        endpoints = list(ctx.target.application_endpoints)
        if not endpoints and not unsafe_db_routines and not ctx.target.source_code_paths:
            return ModuleExecutionResult(
                module_id=self.module_id,
                module_name=self.module_name,
                target=self._target_label(ctx),
                test_description=self.test_description,
                status="Skipped",
                tests_passed=0,
                tests_skipped=1,
                skip_reasons=[
                    "No approved application/API endpoints, ORM sources, or vulnerable DB routines available for SQLi validation."
                ],
                summary="Skipped: no application endpoints or injectable DB routines supplied.",
            )

        findings = []
        evidence_items = []
        passed = 0
        skipped = 0
        skip_reasons: list[str] = []
        seq = 1

        # Database-Level Stored Routine / Trigger Injection Surface
        if unsafe_db_routines:
            passed += 1
            f, ev = self._create_finding(
                ctx,
                seq_index=seq,
                check_id="SQLI-DB-STORED-DYNAMIC",
                title="Database-Level SQL Injection Vector in Stored Routines / Triggers",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
                cvss4_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
                cwe="CWE-89",
                affected_component=", ".join(str(r.get("name")) for r in unsafe_db_routines[:8]),
                description=(
                    "Database-internal stored procedures or triggers concatenate dynamic SQL "
                    "(`EXECUTE IMMEDIATE`/`PREPARE`/`sp_executesql` + concatenation), introducing Database-level SQLi risk."
                ),
                impact="Low-privilege routine callers or stored values can trigger arbitrary SQL inside database engine privileges.",
                evidence_text=str([{"name": r.get("name"), "snippet": str(r.get("sql", ""))[:200]} for r in unsafe_db_routines[:5]]),
                reproduction_steps=["Inspect routine definitions retrieved by connector metadata query."],
                poc=str(unsafe_db_routines[0].get("name")),
                root_cause="String concatenation inside database stored procedure/trigger code.",
                remediation="Replace dynamic concatenation with parameterized `USING` / `sp_executesql` parameters.",
                validation_status=ValidationStatus.CONFIRMED,
                confidence="High",
                confidence_score=0.90,
                injection_layer="Database-level",
            )
            findings.append(f)
            evidence_items.append(ev)
            seq += 1

        # Parameterized query / ORM static correlation when source files exist
        if ctx.target.source_code_paths:
            for sp in [Path(x) for x in ctx.target.source_code_paths if x]:
                if not sp.exists():
                    continue
                target_files = [sp] if sp.is_file() else [
                    c for c in sp.rglob("*") if c.is_file() and c.suffix.lower() in (".py", ".js", ".ts", ".java", ".cs", ".go", ".php")
                ]
                for fp in target_files[:100]:
                    passed += 1
                    txt = fp.read_text(encoding="utf-8", errors="replace")
                    hits = [
                        f"{fp.name}:{idx}: {line.strip()[:140]}"
                        for idx, line in enumerate(txt.splitlines(), 1)
                        if _ORM_UNPARAMETERIZED_RE.search(line)
                    ]
                    if hits:
                        f, ev = self._create_finding(
                            ctx,
                            seq_index=seq,
                            check_id="SQLI-ORM-PARAMETERIZATION-GAP",
                            title=f"Application-Level Unparameterized Query / ORM Construction in {fp.name}",
                            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                            cwe="CWE-89",
                            affected_component=str(fp),
                            description="Application code constructs queries dynamically via ORM raw query sinks or string formatting instead of bound parameters.",
                            impact="Permits application-level SQL injection when tainted inputs reach query sinks.",
                            evidence_text="\n".join(hits[:8]),
                            reproduction_steps=[f"Inspect `{fp}` lines flagged for missing query parameterization."],
                            poc=hits[0],
                            root_cause="Missing bound parameter enforcement in application data access / ORM layer.",
                            remediation="Convert raw interpolated SQL and ORM `.raw()`/`.$queryRawUnsafe()` calls to parameterized bindings.",
                            validation_status=ValidationStatus.SUSPECTED,
                            confidence="Medium",
                            confidence_score=0.70,
                            injection_layer="Application-level",
                        )
                        findings.append(f)
                        evidence_items.append(ev)
                        seq += 1

        second_order_tracked: list[dict[str, Any]] = []
        waf_reported_eps: set[str] = set()

        if endpoints:
            with httpx.Client(timeout=ctx.safety_options.query_timeout_sec, follow_redirects=False, verify=False) as client:
                for raw_ep in endpoints:
                    ctx.safety_guard.assert_target_in_scope(raw_ep)
                    parsed = urlparse(raw_ep)
                    qs = parse_qs(parsed.query, keep_blank_values=True)
                    params = list(qs.keys()) or ["id"]
                    base_url = raw_ep if qs else f"{raw_ep}?id=1"

                    # Statistical 3-sample latency + normalized baseline differential capture
                    base_latencies: list[float] = []
                    base_resp = None
                    try:
                        for _ in range(3):
                            ctx.safety_guard.rate_limiter.acquire()
                            t_b0 = time.monotonic()
                            base_resp = client.get(base_url)
                            base_latencies.append(time.monotonic() - t_b0)
                    except Exception as exc:
                        skipped += 1
                        skip_reasons.append(f"Endpoint '{raw_ep}' unreachable: {exc}")
                        continue

                    assert base_resp is not None
                    base_mean = statistics.mean(base_latencies)
                    base_stdev = statistics.stdev(base_latencies) if len(base_latencies) > 1 else 0.0
                    base_norm = _normalize_body(base_resp.text)
                    base_len = len(base_norm)
                    found_on_param: set[tuple[str, str]] = set()
                    detected_ep_engine: str | None = None

                    def _record_waf_if_needed(
                        waf_sig: str,
                        probe_url: str,
                        probe_payload: str,
                        _raw_ep: str = raw_ep,
                        _path: str = parsed.path,
                        _base_url: str = base_url,
                    ) -> None:
                        nonlocal seq
                        if _raw_ep in waf_reported_eps:
                            return
                        waf_reported_eps.add(_raw_ep)
                        f, ev = self._create_finding(
                            ctx,
                            seq_index=seq,
                            check_id="SQLI-WAF-DETECTED",
                            title=f"WAF / Security Filter Interference Detected on {_path or '/'}",
                            severity=Severity.INFORMATIONAL,
                            cvss_score=0.0,
                            cwe="CWE-693",
                            affected_component=_path or _raw_ep,
                            description=(
                                f"Active WAF/IPS interference (`{waf_sig}`) intercepted SQLi probes on `{_raw_ep}`. "
                                "Payloads blocked by upstream security controls are excluded from SQLi false positives."
                            ),
                            impact="Security filtering may mask underlying unparameterized queries from black-box probes.",
                            evidence_text=f"Blocked probe URL: {probe_url}\nPayload: {probe_payload}\nSignal: {waf_sig}",
                            reproduction_steps=[f"Compare benign baseline `{_base_url}` vs probe `{probe_url}`."],
                            poc=waf_sig,
                            root_cause="WAF/IPS inspects inbound SQL keywords/syntax prior to application query execution.",
                            remediation="Ensure application-level parameterized queries are verified in source/white-box testing in addition to WAF rules.",
                            validation_status=ValidationStatus.CONFIRMED,
                            confidence="High",
                            confidence_score=0.90,
                            injection_layer="Application-level",
                        )
                        findings.append(f)
                        evidence_items.append(ev)
                        seq += 1

                    for param in params:
                        # 1. Error-based & Parameter manipulation & Stored procedure (HTTP/App surface)
                        for cat_name in ("error_based", "parameter_manipulation", "stored_procedure"):
                            if cat_name not in selected_cats:
                                continue
                            cat = categories_data.get(cat_name, {})
                            eng_key = detected_ep_engine or engine
                            items = list(cat.get("engines", {}).get("common", [])) + list(
                                cat.get("engines", {}).get(eng_key, [])
                            )
                            for pitem in items:
                                payload = str(pitem["payload"])
                                ctx.safety_guard.validate_payload(payload)
                                ctx.safety_guard.rate_limiter.acquire()
                                test_url = _inject_url_param(base_url, param, payload)
                                resp = client.get(test_url)
                                passed += 1

                                waf_sig = _detect_waf(resp, base_resp.status_code)
                                if waf_sig:
                                    _record_waf_if_needed(waf_sig, test_url, payload)
                                    continue

                                body_low = resp.text.lower()
                                fp_eng = _identify_db_engine_from_error(body_low)
                                if fp_eng and not detected_ep_engine:
                                    detected_ep_engine = fp_eng

                                matched_sig = next(
                                    (
                                        s
                                        for s in pitem.get("expected_signals", [])
                                        if s.lower() in body_low and s.lower() not in base_resp.text.lower()
                                    ),
                                    None,
                                )
                                if matched_sig and (param, cat_name) not in found_on_param:
                                    ctx.safety_guard.rate_limiter.acquire()
                                    benign_resp = client.get(_inject_url_param(base_url, param, "1"))
                                    if matched_sig.lower() in benign_resp.text.lower():
                                        continue
                                    ctx.safety_guard.rate_limiter.acquire()
                                    repeat_resp = client.get(test_url)
                                    repeatable = matched_sig.lower() in repeat_resp.text.lower()
                                    c_score, v_status, c_label = _confidence_score(
                                        0.91, repeatable=repeatable, engine_specific=bool(fp_eng)
                                    )
                                    found_on_param.add((param, cat_name))
                                    f, ev = self._create_finding(
                                        ctx,
                                        seq_index=seq,
                                        check_id=f"SQLI-{cat_name.upper()}",
                                        title=f"{cat_name.replace('_', ' ').title()} SQL Injection in Parameter '{param}'",
                                        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                                        cwe="CWE-89",
                                        affected_component=f"{parsed.path or '/'}?{param}=",
                                        description=(
                                            f"Injecting payload `{payload}` into `{param}` elicited "
                                            f"{fp_eng or 'SQL'} database error signature `{matched_sig}` (HTTP {resp.status_code})."
                                        ),
                                        impact="Attackers can manipulate application SQL queries to extract unauthorized data or bypass logic.",
                                        evidence_text=(
                                            f"Request URL: {test_url}\nHTTP Status: {resp.status_code}\n"
                                            f"Matched Signature: {matched_sig}\nDetected Engine: {fp_eng or engine}\n"
                                            f"Confidence Score: {c_score:.2f} | Repeatable: {repeatable}\n"
                                            f"Snippet: {resp.text[:300]}"
                                        ),
                                        reproduction_steps=[
                                            f"Send HTTP GET to `{test_url}`.",
                                            f"Compare differential output against benign `{_inject_url_param(base_url, param, '1')}`.",
                                        ],
                                        poc=f"GET {test_url}",
                                        root_cause="User-controlled parameter concatenated directly into SQL statement without parameterization.",
                                        remediation="Use parameterized prepared statements / bound parameters and suppress raw DB errors.",
                                        validation_status=v_status,
                                        confidence=c_label,
                                        confidence_score=c_score,
                                        injection_layer="Application-level",
                                    )
                                    findings.append(f)
                                    evidence_items.append(ev)
                                    seq += 1

                        # 2. UNION-based
                        if "union_based" in selected_cats:
                            cat = categories_data.get("union_based", {})
                            eng_key = detected_ep_engine or engine
                            items = list(cat.get("engines", {}).get("common", [])) + list(
                                cat.get("engines", {}).get(eng_key, [])
                            )
                            for pitem in items:
                                payload = str(pitem["payload"])
                                canary = str(pitem["canary"])
                                ctx.safety_guard.validate_payload(payload)
                                ctx.safety_guard.rate_limiter.acquire()
                                test_url = _inject_url_param(base_url, param, payload)
                                resp = client.get(test_url)
                                passed += 1
                                waf_sig = _detect_waf(resp, base_resp.status_code)
                                if waf_sig:
                                    _record_waf_if_needed(waf_sig, test_url, payload)
                                    continue
                                if canary in resp.text and canary not in base_resp.text and (param, "union") not in found_on_param:
                                    found_on_param.add((param, "union"))
                                    f, ev = self._create_finding(
                                        ctx,
                                        seq_index=seq,
                                        check_id="SQLI-UNION",
                                        title=f"UNION-Based SQL Injection Confirmed in Parameter '{param}'",
                                        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                                        cwe="CWE-89",
                                        affected_component=f"{parsed.path or '/'}?{param}=",
                                        description=f"Safe canary `{canary}` returned via UNION SELECT probe in `{param}`.",
                                        impact="Attackers can append arbitrary SELECT queries to exfiltrate database tables.",
                                        evidence_text=f"URL: {test_url}\nCanary reflected: {canary}\nSnippet: {resp.text[:300]}",
                                        reproduction_steps=[f"Request `{test_url}` and observe safe canary string `{canary}`."],
                                        poc=f"GET {test_url}",
                                        root_cause="Unsafe SQL string concatenation in query result endpoint.",
                                        remediation="Replace dynamic SQL concatenation with parameterized queries.",
                                        validation_status=ValidationStatus.CONFIRMED,
                                        confidence="High",
                                        confidence_score=0.97,
                                        injection_layer="Application-level",
                                    )
                                    findings.append(f)
                                    evidence_items.append(ev)
                                    seq += 1

                        # 3. Boolean-based blind (normalized differential + similarity ratio analysis)
                        if "boolean_blind" in selected_cats:
                            cat = categories_data.get("boolean_blind", {})
                            items = list(cat.get("engines", {}).get("common", []))
                            for pitem in items:
                                tp, fp = str(pitem["true_payload"]), str(pitem["false_payload"])
                                ctx.safety_guard.validate_payload(tp)
                                ctx.safety_guard.validate_payload(fp)
                                ctx.safety_guard.rate_limiter.acquire()
                                r_true = client.get(_inject_url_param(base_url, param, tp))
                                ctx.safety_guard.rate_limiter.acquire()
                                r_false = client.get(_inject_url_param(base_url, param, fp))
                                passed += 2

                                if _detect_waf(r_true, base_resp.status_code) or _detect_waf(r_false, base_resp.status_code):
                                    _record_waf_if_needed("WAF block on boolean probe", raw_ep, tp)
                                    continue

                                true_norm = _normalize_body(r_true.text)
                                false_norm = _normalize_body(r_false.text)
                                sim_ratio = difflib.SequenceMatcher(None, true_norm[:2000], false_norm[:2000]).ratio()
                                len_diff = abs(len(true_norm) - len(false_norm))
                                if (
                                    r_true.status_code == 200
                                    and true_norm != false_norm
                                    and (len_diff >= 10 or sim_ratio < 0.92)
                                    and (param, "boolean") not in found_on_param
                                ):
                                    ctx.safety_guard.rate_limiter.acquire()
                                    r_true2 = client.get(_inject_url_param(base_url, param, tp))
                                    ctx.safety_guard.rate_limiter.acquire()
                                    r_false2 = client.get(_inject_url_param(base_url, param, fp))
                                    repeatable = (_normalize_body(r_true2.text) == true_norm) and (
                                        _normalize_body(r_false2.text) == false_norm
                                    )
                                    c_score, v_status, c_label = _confidence_score(0.89, repeatable=repeatable)
                                    found_on_param.add((param, "boolean"))
                                    f, ev = self._create_finding(
                                        ctx,
                                        seq_index=seq,
                                        check_id="SQLI-BOOLEAN-BLIND",
                                        title=f"Boolean-Based Blind SQL Injection in Parameter '{param}'",
                                        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
                                        cwe="CWE-89",
                                        affected_component=f"{parsed.path or '/'}?{param}=",
                                        description=(
                                            f"Normalized differential response divergence (similarity={sim_ratio:.2f}, "
                                            f"TRUE len={len(true_norm)}, FALSE len={len(false_norm)}) between SQL predicates."
                                        ),
                                        impact="Attackers can infer sensitive database contents bit-by-bit via boolean inference.",
                                        evidence_text=(
                                            f"Normalized True Len={len(true_norm)}, False Len={len(false_norm)}, "
                                            f"Baseline Len={base_len}, Similarity={sim_ratio:.3f}, Repeatable={repeatable}, Score={c_score:.2f}"
                                        ),
                                        reproduction_steps=[
                                            f"Compare TRUE URL `{_inject_url_param(base_url, param, tp)}` "
                                            f"against FALSE URL `{_inject_url_param(base_url, param, fp)}`."
                                        ],
                                        poc=f"TRUE={tp} | FALSE={fp}",
                                        root_cause="Unparameterized predicate embedded in SQL WHERE clause.",
                                        remediation="Bind parameters strictly using prepared statements.",
                                        validation_status=v_status,
                                        confidence=c_label,
                                        confidence_score=c_score,
                                        injection_layer="Application-level",
                                    )
                                    findings.append(f)
                                    evidence_items.append(ev)
                                    seq += 1

                        # 4. Statistical Time-based blind (3-sample baseline + repeat + 0-delay false-positive check)
                        if "time_blind" in selected_cats:
                            cat = categories_data.get("time_blind", {})
                            eng_key = detected_ep_engine or engine
                            items = list(cat.get("engines", {}).get(eng_key, []))
                            for pitem in items:
                                payload = str(pitem["payload"])
                                expected_delay = float(pitem.get("delay_seconds", 1.5))
                                ctx.safety_guard.validate_payload(payload)
                                ctx.safety_guard.rate_limiter.acquire()
                                t0 = time.monotonic()
                                r_delay1 = client.get(_inject_url_param(base_url, param, payload))
                                dt = time.monotonic() - t0
                                passed += 1
                                if _detect_waf(r_delay1, base_resp.status_code):
                                    _record_waf_if_needed("WAF block on time probe", raw_ep, payload)
                                    continue

                                threshold = max(0.35, expected_delay * 0.70, base_mean + max(0.25, 3 * base_stdev))
                                if dt >= threshold:
                                    ctx.safety_guard.rate_limiter.acquire()
                                    t1 = time.monotonic()
                                    _ = client.get(_inject_url_param(base_url, param, payload))
                                    dt2 = time.monotonic() - t1
                                    # Zero-delay / benign control latency check to distinguish network spike from SQL sleep
                                    ctx.safety_guard.rate_limiter.acquire()
                                    t_ctrl = time.monotonic()
                                    _ = client.get(_inject_url_param(base_url, param, "1"))
                                    dt_ctrl = time.monotonic() - t_ctrl
                                    repeatable = (dt2 >= threshold) and (dt_ctrl < dt * 0.55)
                                    c_score, v_status, c_label = _confidence_score(0.92, repeatable=repeatable, engine_specific=True)
                                    f, ev = self._create_finding(
                                        ctx,
                                        seq_index=seq,
                                        check_id="SQLI-TIME-BLIND",
                                        title=f"Time-Based Blind SQL Injection in Parameter '{param}'",
                                        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
                                        cwe="CWE-89",
                                        affected_component=f"{parsed.path or '/'}?{param}=",
                                        description=(
                                            f"Statistical timing validation confirmed controlled delay ({dt:.2f}s / {dt2:.2f}s) "
                                            f"against 3-sample baseline ({base_mean:.2f}s +/- {base_stdev:.2f}s, ctrl={dt_ctrl:.2f}s)."
                                        ),
                                        impact="Attackers can infer database contents using conditional timing side channels.",
                                        evidence_text=(
                                            f"BaselineMean={base_mean:.2f}s (stdev={base_stdev:.2f}s), "
                                            f"Probe1={dt:.2f}s, Probe2={dt2:.2f}s, Control={dt_ctrl:.2f}s, Score={c_score:.2f}"
                                        ),
                                        reproduction_steps=[f"Send `{_inject_url_param(base_url, param, payload)}` and measure response latency."],
                                        poc=payload,
                                        root_cause="Unparameterized SQL expression allows injected sleep/delay functions.",
                                        remediation="Use parameterized queries and strict input validation.",
                                        validation_status=v_status,
                                        confidence=c_label,
                                        confidence_score=c_score,
                                        injection_layer="Application-level",
                                    )
                                    findings.append(f)
                                    evidence_items.append(ev)
                                    seq += 1

                    # 5. Auth Bypass check
                    if "auth_bypass" in selected_cats and "login" in raw_ep.lower():
                        for pitem in categories_data.get("auth_bypass", {}).get("engines", {}).get("common", []):
                            u_pay = str(pitem["username_payload"])
                            p_pay = str(pitem["password_payload"])
                            ctx.safety_guard.validate_payload(u_pay)
                            ctx.safety_guard.rate_limiter.acquire()
                            resp = client.post(raw_ep, json={"username": u_pay, "password": p_pay})
                            passed += 1
                            if _detect_waf(resp, 200):
                                _record_waf_if_needed("WAF block on login probe", raw_ep, u_pay)
                                continue
                            body_low = resp.text.lower()
                            if (
                                resp.status_code == 200
                                and any(tok in body_low for tok in ("authenticated", "token", "welcome", "logged_in", "success"))
                                and "invalid" not in body_low
                            ):
                                f, ev = self._create_finding(
                                    ctx,
                                    seq_index=seq,
                                    check_id="SQLI-AUTH-BYPASS",
                                    title="Authentication Bypass via SQL Injection",
                                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                    cwe="CWE-89",
                                    affected_component=parsed.path or raw_ep,
                                    description=f"Login endpoint `{raw_ep}` returned authenticated response for SQLi username payload `{u_pay}`.",
                                    impact="Unauthenticated attackers can bypass login controls entirely.",
                                    evidence_text=f"POST {raw_ep} -> HTTP {resp.status_code}: {resp.text[:300]}",
                                    reproduction_steps=[f"POST JSON `{{\"username\": \"{u_pay}\", \"password\": \"{p_pay}\"}}` to `{raw_ep}`."],
                                    poc=f"POST {raw_ep} username={u_pay}",
                                    root_cause="Authentication query constructs SQL string directly from username/password inputs.",
                                    remediation="Use parameterized queries for credential lookup and constant-time password hash verification.",
                                    validation_status=ValidationStatus.CONFIRMED,
                                    confidence="High",
                                    confidence_score=0.95,
                                    injection_layer="Application-level",
                                )
                                findings.append(f)
                                evidence_items.append(ev)
                                seq += 1
                                break

                    # 6. Out-of-Band checks
                    if "out_of_band" in selected_cats:
                        if not ctx.safety_options.oob_callback_host:
                            skipped += 1
                            skip_reasons.append("Out-of-band SQLi skipped: no approved --oob-callback-host configured.")
                        else:
                            ctx.safety_guard.require_intrusive_authorization("out_of_band_sqli")
                            cb_host = ctx.safety_options.oob_callback_host.strip()
                            eng_key = detected_ep_engine or engine
                            oob_items = list(categories_data.get("out_of_band", {}).get("engines", {}).get(eng_key, []))
                            for oitem in oob_items:
                                token = uuid.uuid4().hex[:10]
                                tpl = str(oitem["payload_template"])
                                oob_payload = tpl.format(
                                    callback_host=cb_host.replace("http://", "").replace("https://", "").split("/")[0],
                                    token=token,
                                )
                                ctx.safety_guard.validate_payload(oob_payload)
                                for param in params:
                                    ctx.safety_guard.rate_limiter.acquire()
                                    _ = client.get(_inject_url_param(base_url, param, oob_payload))
                                    passed += 1
                                    if cb_host.startswith(("http://", "https://")):
                                        try:
                                            verify_r = client.get(f"{cb_host.rstrip('/')}/verify/{token}")
                                            if verify_r.status_code == 200 and token in verify_r.text:
                                                f, ev = self._create_finding(
                                                    ctx,
                                                    seq_index=seq,
                                                    check_id="SQLI-OUT-OF-BAND",
                                                    title=f"Out-of-Band SQL Injection Confirmed in Parameter '{param}'",
                                                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N",
                                                    cwe="CWE-89",
                                                    affected_component=f"{parsed.path or '/'}?{param}=",
                                                    description=f"Database triggered confirmed out-of-band callback for token `{token}`.",
                                                    impact="Attackers can exfiltrate data or SSRF/DNS-tunnel via out-of-band database functions.",
                                                    evidence_text=f"Payload={oob_payload}\nCallback Verified={verify_r.text[:200]}",
                                                    reproduction_steps=[f"Inject `{oob_payload}` into `{param}` and monitor `{cb_host}`."],
                                                    poc=oob_payload,
                                                    root_cause="Unparameterized SQL permits external network/UNC primitives.",
                                                    remediation="Use parameterized queries and block outbound DB server network egress.",
                                                    validation_status=ValidationStatus.CONFIRMED,
                                                    confidence="High",
                                                    confidence_score=0.98,
                                                    injection_layer="Application-level",
                                                )
                                                findings.append(f)
                                                evidence_items.append(ev)
                                                seq += 1
                                        except Exception:
                                            pass

                    # 6b. HTTP Header SQLi checks
                    if ctx.safety_options.test_http_headers and "error_based" in selected_cats:
                        for hdr_name in ("User-Agent", "X-Forwarded-For"):
                            ctx.safety_guard.rate_limiter.acquire()
                            try:
                                rh = client.get(base_url, headers={hdr_name: "'"})
                                passed += 1
                                if _detect_waf(rh, base_resp.status_code):
                                    _record_waf_if_needed(f"WAF block on header {hdr_name}", base_url, "'")
                                    continue
                                if rh.status_code >= 500 and any(
                                    sig in rh.text.lower() and sig not in base_resp.text.lower()
                                    for sig in ("sql syntax", "sqlite_error", "ora-", "sqlstate", "pg_query")
                                ):
                                    f, ev = self._create_finding(
                                        ctx,
                                        seq_index=seq,
                                        check_id="SQLI-HEADER-ERROR",
                                        title=f"SQL Injection via HTTP Header '{hdr_name}'",
                                        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                                        cwe="CWE-89",
                                        affected_component=f"{parsed.path or '/'} [Header:{hdr_name}]",
                                        description=f"Injecting single quote into HTTP `{hdr_name}` header caused database SQL error.",
                                        impact="Attackers can exploit SQL injection through HTTP logging/analytics headers.",
                                        evidence_text=f"Header {hdr_name}: ' -> HTTP {rh.status_code}: {rh.text[:250]}",
                                        reproduction_steps=[f"Send GET `{base_url}` with header `{hdr_name}: '`."],
                                        poc=f"{hdr_name}: '",
                                        root_cause="HTTP header values concatenated directly into SQL queries.",
                                        remediation="Parameterize all queries consuming HTTP headers.",
                                        validation_status=ValidationStatus.CONFIRMED,
                                        confidence="High",
                                        confidence_score=0.91,
                                        injection_layer="Application-level",
                                    )
                                    findings.append(f)
                                    evidence_items.append(ev)
                                    seq += 1
                            except Exception:
                                pass

                    # 6c. Custom tester-supplied payloads
                    for custom in ctx.safety_options.custom_payloads:
                        ctx.safety_guard.validate_payload(custom)
                        for param in params:
                            ctx.safety_guard.rate_limiter.acquire()
                            rc = client.get(_inject_url_param(base_url, param, custom))
                            passed += 1
                            if rc.status_code >= 500 and any(
                                sig in rc.text.lower() and sig not in base_resp.text.lower()
                                for sig in ("sql syntax", "sqlite_error", "ora-", "sqlstate", "syntax error")
                            ):
                                f, ev = self._create_finding(
                                    ctx,
                                    seq_index=seq,
                                    check_id="SQLI-CUSTOM-PAYLOAD",
                                    title=f"SQL Error Triggered by Custom Payload in Parameter '{param}'",
                                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
                                    cwe="CWE-89",
                                    affected_component=f"{parsed.path or '/'}?{param}=",
                                    description=f"Custom tester payload `{custom}` elicited a SQL error response.",
                                    impact="Indicates unsafe SQL handling of user-controlled parameter.",
                                    evidence_text=rc.text[:300],
                                    reproduction_steps=[f"Send GET `{_inject_url_param(base_url, param, custom)}`."],
                                    poc=custom,
                                    root_cause="Unparameterized SQL construction.",
                                    remediation="Use parameterized queries.",
                                    validation_status=ValidationStatus.SUSPECTED,
                                    confidence="Medium",
                                    confidence_score=0.60,
                                    injection_layer="Application-level",
                                )
                                findings.append(f)
                                evidence_items.append(ev)
                                seq += 1

                    # 7. Second-order tracking across write->read paths
                    if "second_order" in selected_cats and any(
                        tok in raw_ep.lower() for tok in ("profile", "register", "comment", "settings", "users")
                    ):
                        pitem = categories_data.get("second_order", {}).get("engines", {}).get("common", [{}])[0]
                        track_id = uuid.uuid4().hex[:6]
                        sp = str(pitem.get("store_payload", "tirdb_2nd_marker'\"")).replace("tirdb_2nd_marker", f"tirdb_{track_id}")
                        ctx.safety_guard.validate_payload(sp)
                        ctx.safety_guard.rate_limiter.acquire()
                        r_store = client.post(raw_ep, json={"username": sp, "display_name": sp})
                        ctx.safety_guard.rate_limiter.acquire()
                        r_read = client.get(raw_ep, params={"username": sp})
                        passed += 2
                        second_order_tracked.append(
                            {
                                "tracking_id": track_id,
                                "store_endpoint": raw_ep,
                                "store_status": r_store.status_code,
                                "read_status": r_read.status_code,
                                "triggered": any(s in r_read.text.lower() for s in pitem.get("followup_signals", [])),
                            }
                        )
                        if second_order_tracked[-1]["triggered"]:
                            f, ev = self._create_finding(
                                ctx,
                                seq_index=seq,
                                check_id="SQLI-SECOND-ORDER",
                                title="Second-Order SQL Injection Detected on Stored Input Reuse",
                                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
                                cwe="CWE-89",
                                affected_component=parsed.path or raw_ep,
                                description=(
                                    f"Tracked stored marker `{track_id}` (`{sp}`) triggered downstream SQL syntax error when reused."
                                ),
                                impact="Stored inputs bypass initial sanitization and execute SQL injection during downstream processing.",
                                evidence_text=f"TrackingID={track_id} | Store HTTP {r_store.status_code} -> Read HTTP {r_read.status_code}: {r_read.text[:300]}",
                                reproduction_steps=[f"Store `{sp}` via POST `{raw_ep}`, then retrieve via GET `{raw_ep}`."],
                                poc=f"Stored marker: {sp}",
                                root_cause="Secondary query interpolates previously stored database values without parameterization.",
                                remediation="Parameterize ALL SQL queries including downstream consumers of stored database columns.",
                                validation_status=ValidationStatus.CONFIRMED,
                                confidence="High",
                                confidence_score=0.92,
                                injection_layer="Application-level",
                                evidence_payload=second_order_tracked[-1],
                            )
                            findings.append(f)
                            evidence_items.append(ev)
                            seq += 1

                # 8. Regression Testing: revalidate previously confirmed/suspected SQLi POCs if supplied in context
                for prev in ctx.previous_findings:
                    if prev.module_id != self.module_id or not prev.poc or not prev.poc.startswith("GET "):
                        continue
                    prev_url = prev.poc[4:].strip()
                    try:
                        ctx.safety_guard.assert_target_in_scope(prev_url)
                        ctx.safety_guard.rate_limiter.acquire()
                        reg_resp = client.get(prev_url)
                        passed += 1
                        still_vuln = reg_resp.status_code >= 500 and any(
                            sig in reg_resp.text.lower()
                            for sig in ("sql syntax", "sqlite_error", "ora-", "sqlstate", "pg_query", "tirdb_union_canary")
                        )
                        if still_vuln:
                            f, ev = self._create_finding(
                                ctx,
                                seq_index=seq,
                                check_id="SQLI-REGRESSION-STILL-VULNERABLE",
                                title=f"SQL Injection Regression: Previously Reported Issue Still Reproducible ({prev.check_id})",
                                cvss_vector=prev.cvss_vector or "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                                cwe="CWE-89",
                                affected_component=prev.affected_component,
                                description=f"Automated regression retest of prior finding `{prev.finding_id}` confirmed payload still succeeds.",
                                impact="Previously identified SQL injection flaw remains unpatched.",
                                evidence_text=f"Retest URL: {prev_url}\nHTTP {reg_resp.status_code}: {reg_resp.text[:250]}",
                                reproduction_steps=[f"Replay regression probe `{prev.poc}`."],
                                poc=prev.poc,
                                root_cause="Remediation incomplete or reverted in target query.",
                                remediation="Re-apply parameterized query remediation and re-verify via TIRdb.",
                                validation_status=ValidationStatus.CONFIRMED,
                                confidence="High",
                                confidence_score=0.95,
                                injection_layer=prev.injection_layer or "Application-level",
                            )
                            findings.append(f)
                            evidence_items.append(ev)
                            seq += 1
                    except Exception:
                        pass

        # 9. Validate any custom payloads even if endpoints had no query loops
        for custom in ctx.safety_options.custom_payloads:
            ctx.safety_guard.validate_payload(custom)

        return ModuleExecutionResult(
            module_id=self.module_id,
            module_name=self.module_name,
            target=self._target_label(ctx),
            test_description=self.test_description,
            status="Completed",
            tests_passed=passed,
            tests_skipped=skipped,
            skip_reasons=skip_reasons,
            findings=findings,
            evidence_items=evidence_items,
            summary=(
                f"SQLi engine ran {passed} validated checks across {len(endpoints)} endpoint(s) "
                f"and {len(unsafe_db_routines)} DB routine(s); {len(findings)} finding(s)."
            ),
        )
