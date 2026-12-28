"""M2: Database Authentication & Access Security module (12 checks + controlled lockout-safe credential testing)."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

import yaml

from ..core.models import ModuleExecutionResult, Severity, ValidationStatus
from ..core.secrets import SecretRedactor
from .base import AssessmentContext, BaseSecurityModule

_RULES_PATH = Path(__file__).resolve().parent.parent / "data" / "rules" / "default_accounts.yaml"


class AuthenticationModule(BaseSecurityModule):
    module_id = "M02"
    module_key = "authentication"
    module_name = "Database Authentication & Access Security"
    test_description = (
        "Assess anonymous/unauthenticated access, default accounts, weak auth plugins/policies, "
        "host restrictions, lockout controls, and exposed credentials."
    )

    def execute(self, ctx: AssessmentContext) -> ModuleExecutionResult:
        return self._run_timed(ctx, self._execute_impl)

    def _execute_impl(self, ctx: AssessmentContext) -> ModuleExecutionResult:
        ctx.safety_guard.check_active()
        rules = yaml.safe_load(_RULES_PATH.read_text(encoding="utf-8"))
        engine = (ctx.snapshot.engine or ctx.target.database_type).lower()
        eng_rules = rules.get("engines", {}).get(engine, {})

        findings = []
        evidence_items = []
        passed = 0
        skipped = 0
        skip_reasons: list[str] = []
        seq = 1

        # 1. Anonymous / Unauthenticated Access
        passed += 1
        if ctx.snapshot.auth_info.anonymous_allowed:
            f, ev = self._create_finding(
                ctx,
                seq_index=seq,
                check_id="AUTH-UNAUTH-ACCESS",
                title=f"Unauthenticated / Anonymous Access Permitted on {engine.upper()}",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                cwe="CWE-306",
                affected_component="Database Authentication Layer",
                description=(
                    f"The {engine} instance allowed connection/command execution without valid authentication "
                    f"(user={ctx.snapshot.auth_info.authenticated_user or 'anonymous'})."
                ),
                impact="Any reachable caller can read, alter, or administer database contents without credentials.",
                evidence_text=f"Mechanisms={ctx.snapshot.auth_info.mechanisms}; anonymous_allowed=True",
                reproduction_steps=[
                    f"Initiate protocol connection to {ctx.target.host}:{ctx.target.port or ctx.snapshot.port} with empty/anonymous credentials.",
                ],
                poc=f"tirdb assess --target {self._target_label(ctx)} --database {engine} --modules authentication",
                root_cause="Database authorization disabled, trust authentication configured, or anonymous account active.",
                remediation="Disable anonymous/trust access and enforce strong SCRAM/caching_sha2_password/role-based authentication.",
                validation_status=ValidationStatus.CONFIRMED,
            )
            findings.append(f)
            evidence_items.append(ev)
            seq += 1

        # 2. Weak Authentication Mechanisms (from wire probe + pg_hba/my.cnf)
        passed += 1
        weak_mechs = list(ctx.snapshot.auth_info.weak_mechanisms)
        for hba_rule in ctx.snapshot.configuration.get("pg_hba_rules", []):
            if str(hba_rule.get("method", "")).lower() in ("trust", "password", "md5"):
                weak_mechs.append(
                    f"pg_hba.conf {hba_rule.get('type')} {hba_rule.get('address')} uses '{hba_rule.get('method')}'"
                )
        if str(ctx.snapshot.configuration.get("password_encryption", "")).lower() == "md5":
            weak_mechs.append("postgresql.conf password_encryption = md5")
        if str(ctx.snapshot.configuration.get("skip_grant_tables", "")).upper() in ("ON", "1", "TRUE"):
            weak_mechs.append("skip_grant_tables enabled (authentication bypassed)")

        if weak_mechs:
            f, ev = self._create_finding(
                ctx,
                seq_index=seq,
                check_id="AUTH-WEAK-MECHANISM",
                title=f"Weak Authentication Mechanism Configured on {engine.upper()}",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
                cwe="CWE-328",
                affected_component="Authentication Plugin / pg_hba / Server Config",
                description="Weak or legacy authentication schemes were observed: " + "; ".join(weak_mechs),
                impact="Passwords or session authenticators can be intercepted, replayed, or cracked offline.",
                evidence_text="\n".join(weak_mechs),
                reproduction_steps=["Inspect server handshake auth plugin and configuration files."],
                poc="; ".join(weak_mechs),
                root_cause="Legacy MD5/cleartext/trust authentication retained instead of SCRAM-SHA-256 or caching_sha2_password.",
                remediation="Upgrade authentication mechanisms to SCRAM-SHA-256 (PostgreSQL/MongoDB) or caching_sha2_password (MySQL) over TLS.",
                validation_status=ValidationStatus.CONFIRMED,
            )
            findings.append(f)
            evidence_items.append(ev)
            seq += 1

        # 2b. Authentication Mechanism Downgrade Detection (protocol-native + config analysis)
        proto = ctx.snapshot.protocol_profile
        downgrade_indicators: list[str] = []
        mechs_lower = [m.lower() for m in ctx.snapshot.auth_info.mechanisms]
        if any(s in m for m in mechs_lower for s in ("caching_sha2_password", "scram-sha-256")) and weak_mechs:
            downgrade_indicators.append(
                "Strong auth coexists with legacy weak fallback mechanisms (" + ", ".join(weak_mechs[:4]) + ")."
            )
        if proto is not None:
            for ic in proto.insecure_protocol_flags:
                if any(k in ic.lower() for k in ("legacy", "md5", "trust", "cleartext", "native_password", "downgrade")):
                    downgrade_indicators.append(f"Protocol engine flagged: {ic}")
        if downgrade_indicators:
            f, ev = self._create_finding(
                ctx,
                seq_index=seq,
                check_id="AUTH-MECH-DOWNGRADE",
                title=f"Authentication Mechanism Downgrade Risk on {engine.upper()}",
                cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N",
                cwe="CWE-757",
                affected_component="Protocol Handshake / Auth Negotiation",
                description="Database server permits downgrade from modern challenge-response auth to weaker legacy plugins: " + "; ".join(downgrade_indicators),
                impact="Active attackers or misconfigured clients may negotiate legacy authentication weaker than policy.",
                evidence_text="\n".join(downgrade_indicators),
                reproduction_steps=["Inspect protocol handshake authentication plugins and pg_hba/auth rules."],
                poc="; ".join(downgrade_indicators[:3]),
                root_cause="Legacy authentication fallback remains permitted for backward compatibility.",
                remediation="Remove legacy auth fallbacks and strictly require SCRAM-SHA-256 / caching_sha2_password.",
                confidence_score=0.90,
            )
            findings.append(f)
            evidence_items.append(ev)
            seq += 1

        # 2c. Certificate-Based Authentication & MFA/IdP Validation
        passed += 1
        cert_hba = [r for r in ctx.snapshot.configuration.get("pg_hba_rules", []) if str(r.get("method", "")).lower() == "cert"]
        cert_users = [u for u in ctx.snapshot.users if "x509" in str(u.get("auth_mechanism", "")).lower() or "cert" in str(u.get("auth_mechanism", "")).lower()]
        if cert_hba or cert_users:
            cert_gaps: list[str] = []
            if ctx.snapshot.tls_info.cert_self_signed:
                cert_gaps.append("Server TLS uses self-signed certificate alongside certificate auth")
            if ctx.snapshot.tls_info.cert_expired:
                cert_gaps.append("Server TLS certificate is expired")
            for ch in cert_hba:
                if "verify-full" not in str(ch.get("options", "")).lower() and "clientcert=1" not in str(ch.get("options", "")).lower():
                    cert_gaps.append(f"pg_hba cert rule lacks clientcert=verify-full ({ch})")
            if cert_gaps:
                f, ev = self._create_finding(
                    ctx,
                    seq_index=seq,
                    check_id="AUTH-CERT-VALIDATION",
                    title="Certificate-Based Database Authentication Validation Weakness",
                    cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N",
                    cwe="CWE-295",
                    affected_component="mTLS / Certificate Auth",
                    description="Certificate-based authentication is referenced, but trust/verification controls have gaps: " + "; ".join(cert_gaps),
                    impact="Improperly validated client/server certificates undermine mutual authentication.",
                    evidence_text="\n".join(cert_gaps),
                    reproduction_steps=["Review TLS certificate chain and cert-auth validation options."],
                    poc="; ".join(cert_gaps[:3]),
                    root_cause="Missing strict CA verification (`verify-full`) or untrusted self-signed root.",
                    remediation="Enforce CA-signed mTLS certificates with CN/SAN subject mapping and CRL/OCSP checks.",
                    confidence_score=0.85,
                )
                findings.append(f)
                evidence_items.append(ev)
                seq += 1

        if engine != "sqlite" and ctx.target.host not in ("config-only", "cloud-metadata") and ctx.snapshot.users:
            has_idp_mfa = any(
                tok in " ".join(mechs_lower + [str(k).lower() for k in ctx.snapshot.configuration.keys()])
                for tok in ("gss", "kerberos", "ldap", "pam", "iam", "oidc", "mfa", "entra", "external", "aws_iam")
            )
            if not has_idp_mfa:
                f, ev = self._create_finding(
                    ctx,
                    seq_index=seq,
                    check_id="AUTH-NO-MFA-IDP",
                    title="No Enterprise MFA / Centralized Identity Provider (IdP) Authentication Detected",
                    severity=Severity.LOW,
                    cvss_score=3.1,
                    cvss_vector="CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N",
                    cwe="CWE-308",
                    affected_component="Identity & MFA Integration",
                    description="All observed database accounts rely on local database credentials without Kerberos/LDAP/PAM/IAM/MFA integration.",
                    impact="Admin and privileged logins lack phishing-resistant MFA and centralized deprovisioning.",
                    evidence_text=f"Observed mechanisms={ctx.snapshot.auth_info.mechanisms}",
                    reproduction_steps=["Check authentication plugins and external directory configuration."],
                    poc="Local-only DB password mechanisms without IdP/MFA",
                    root_cause="Direct local password auth used instead of federated IAM/Kerberos/MFA.",
                    remediation="Integrate privileged human/DBA access with centralized SSO/IAM/PAM enforcing MFA.",
                    validation_status=ValidationStatus.SUSPECTED,
                    confidence="Medium",
                    confidence_score=0.65,
                )
                findings.append(f)
                evidence_items.append(ev)
                seq += 1

        # 3. Account Audit (wildcards, inactive/disabled usable, shared accounts, password expiration/policy)
        if ctx.snapshot.users:
            passed += 1
            wildcard_users = [u["username"] for u in ctx.snapshot.users if str(u.get("host", "")) in ("%", "*")]
            unexpired = [
                u["username"]
                for u in ctx.snapshot.users
                if u.get("password_expired") is False and u.get("username") not in ("mysql.sys", "mysql.session")
            ]
            shared_names = [
                u["username"]
                for u in ctx.snapshot.users
                if str(u.get("username", "")).lower() in ("admin", "shared", "team", "dev", "app", "test", "guest")
            ]
            weak_plugin_users = [
                f"{u.get('username')}@{u.get('host', '*')}:{u.get('auth_mechanism')}"
                for u in ctx.snapshot.users
                if str(u.get("auth_mechanism", "")).lower() in eng_rules.get("weak_auth_plugins", [])
            ]

            if wildcard_users:
                f, ev = self._create_finding(
                    ctx,
                    seq_index=seq,
                    check_id="AUTH-HOST-WILDCARD",
                    title="Database Accounts Lack Host/IP Source Restrictions ('%' Wildcard)",
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N",
                    cwe="CWE-284",
                    affected_component="User Account Host Allowlist",
                    description=f"Accounts permitted to connect from any host ('%'): {', '.join(wildcard_users[:20])}",
                    impact="Compromised credentials can be used from unauthorized network segments.",
                    evidence_text=f"Wildcard host accounts: {', '.join(wildcard_users[:20])}",
                    reproduction_steps=["Query mysql.user / pg_hba.conf host bindings."],
                    poc=f"Wildcard host accounts detected: {len(wildcard_users)}",
                    root_cause="Accounts provisioned with '%' host mask instead of application subnet CIDR/IP.",
                    remediation="Restrict database accounts to explicit application host IPs or private CIDR ranges.",
                )
                findings.append(f)
                evidence_items.append(ev)
                seq += 1

            if shared_names:
                f, ev = self._create_finding(
                    ctx,
                    seq_index=seq,
                    check_id="AUTH-SHARED-ACCOUNTS",
                    title="Generic / Potentially Shared Database Accounts Detected",
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N",
                    cwe="CWE-287",
                    affected_component="Database User Accounts",
                    description=f"Generic/shared-style accounts found: {', '.join(shared_names)}",
                    impact="Shared accounts obscure individual accountability in audit logs and impede credential rotation.",
                    evidence_text=f"Accounts: {', '.join(shared_names)}",
                    reproduction_steps=["Enumerate database user accounts and review naming/ownership."],
                    poc=f"Shared account names: {', '.join(shared_names)}",
                    root_cause="Generic shared usernames created instead of named personal/service accounts.",
                    remediation="Replace shared accounts with dedicated, per-user and per-service identities.",
                    validation_status=ValidationStatus.SUSPECTED,
                    confidence="Medium",
                )
                findings.append(f)
                evidence_items.append(ev)
                seq += 1

            if weak_plugin_users:
                f, ev = self._create_finding(
                    ctx,
                    seq_index=seq,
                    check_id="AUTH-ACCOUNT-HASHING",
                    title="Database Accounts Using Weak Password Hashing Plugins",
                    cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
                    cwe="CWE-916",
                    affected_component="Account Credential Storage",
                    description=f"Accounts configured with weak auth/hashing plugins: {', '.join(weak_plugin_users[:15])}",
                    impact="Increases feasibility of offline password cracking if authentication hashes are exposed.",
                    evidence_text="\n".join(weak_plugin_users[:15]),
                    reproduction_steps=["Inspect user authentication plugin column in database catalog."],
                    poc="; ".join(weak_plugin_users[:5]),
                    root_cause="Users created prior to stronger default plugin migration.",
                    remediation="Alter accounts to use caching_sha2_password or SCRAM-SHA-256 and rotate credentials.",
                )
                findings.append(f)
                evidence_items.append(ev)
                seq += 1

            unpol_msg = ""
            if engine in ("mysql", "mariadb") and unexpired and "validate_password.policy" not in ctx.snapshot.configuration:
                unpol_msg = f"MySQL validate_password plugin absent; {len(unexpired)} account(s) without rotation expiry."
            elif engine == "postgresql":
                no_exp = [u["username"] for u in ctx.snapshot.users if u.get("can_login", True) and not u.get("valid_until") and not u.get("password_expired")]
                if no_exp and "password_encryption" in ctx.snapshot.configuration:
                    unpol_msg = f"PostgreSQL login roles lack VALID UNTIL expiration: {', '.join(no_exp[:8])}."
            elif engine == "mssql":
                no_exp_ms = [u["username"] for u in ctx.snapshot.users if u.get("is_expiration_checked") is False]
                if no_exp_ms:
                    unpol_msg = f"MSSQL logins with CHECK_EXPIRATION=OFF: {', '.join(no_exp_ms[:8])}."

            if unpol_msg:
                f, ev = self._create_finding(
                    ctx,
                    seq_index=seq,
                    check_id="AUTH-PWD-POLICY",
                    title="Missing Password Complexity / Rotation Policy Enforcement",
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
                    cwe="CWE-521",
                    affected_component="Password Policy Configuration",
                    description=unpol_msg,
                    impact="Users may set weak passwords or retain static credentials indefinitely without rotation.",
                    evidence_text=unpol_msg,
                    reproduction_steps=["Inspect password complexity plugin, CHECK_EXPIRATION, or VALID UNTIL role attributes."],
                    poc=unpol_msg,
                    root_cause="Password complexity and rotation lifetime controls not enforced.",
                    remediation="Enforce strong password validation rules and bounded password expiration/rotation.",
                )
                findings.append(f)
                evidence_items.append(ev)
                seq += 1

            # Check #4b: Service account hygiene (wildcard hosts + no rotation + high privilege)
            svc_risky = [
                u["username"]
                for u in ctx.snapshot.users
                if any(tok in str(u.get("username", "")).lower() for tok in ("svc", "app", "api", "web", "etl", "batch", "report"))
                and (str(u.get("host", "")) in ("%", "*") or u.get("is_superuser") or not u.get("password_expired", True))
            ]
            if svc_risky:
                f, ev = self._create_finding(
                    ctx,
                    seq_index=seq,
                    check_id="AUTH-SERVICE-ACCOUNT-HYGIENE",
                    title="Service Accounts Exhibit Elevated Blast Radius or Missing Rotation",
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N",
                    cwe="CWE-250",
                    affected_component=", ".join(svc_risky[:10]),
                    description=f"Non-human service account(s) lack host pinning, rotation controls, or least-privilege isolation: {', '.join(svc_risky)}.",
                    impact="Service token leakage grants persistent cross-network access without timely rotation.",
                    evidence_text=f"Service accounts flagged: {svc_risky}",
                    reproduction_steps=["Audit service account host restrictions, privileges, and expiration metadata."],
                    poc=", ".join(svc_risky),
                    root_cause="Service accounts provisioned like long-lived interactive administrators.",
                    remediation="Pin service accounts to application CIDRs, isolate via least privilege, and automate secret rotation.",
                    confidence_score=0.88,
                )
                findings.append(f)
                evidence_items.append(ev)
                seq += 1

            # Check #4: Inactive / expired accounts that remain unlocked & usable
            usable_expired = [
                u["username"]
                for u in ctx.snapshot.users
                if u.get("password_expired") and not u.get("account_locked")
            ]
            if usable_expired:
                f, ev = self._create_finding(
                    ctx,
                    seq_index=seq,
                    check_id="AUTH-EXPIRED-UNLOCKED",
                    title="Expired or Inactive Accounts Remain Unlocked",
                    cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
                    cwe="CWE-287",
                    affected_component=", ".join(usable_expired[:10]),
                    description=f"Accounts with expired passwords remain unlocked: {', '.join(usable_expired[:10])}.",
                    impact="Stale or unattended accounts may still permit authentication or password-reset abuse.",
                    evidence_text=f"Expired yet unlocked accounts: {usable_expired}",
                    reproduction_steps=["Inspect account_locked vs password_expired flags in user catalog."],
                    poc=", ".join(usable_expired[:5]),
                    root_cause="Account lifecycle policy omits automatic locking after expiration/inactivity.",
                    remediation="Lock and decommission inactive or expired database accounts.",
                )
                findings.append(f)
                evidence_items.append(ev)
                seq += 1

            # Check #9: Failed-login monitoring & account lockout controls
            lockout_missing_reason = ""
            if engine in ("mysql", "mariadb") and ctx.snapshot.configuration.get("connection_control_active") is False:
                lockout_missing_reason = "MySQL connection_control plugin is not active"
            elif engine == "oracle":
                unlim = [
                    p
                    for p in ctx.snapshot.configuration.get("oracle_profiles", [])
                    if p.get("resource") == "FAILED_LOGIN_ATTEMPTS" and str(p.get("limit", "")).upper() == "UNLIMITED"
                ]
                if unlim:
                    lockout_missing_reason = f"Oracle profile(s) set FAILED_LOGIN_ATTEMPTS=UNLIMITED: {unlim}"
            elif engine == "mssql":
                unpol = [u["username"] for u in ctx.snapshot.users if u.get("policy_checked") is False]
                if unpol:
                    lockout_missing_reason = f"MSSQL SQL logins with CHECK_POLICY=OFF: {', '.join(unpol[:10])}"

            if lockout_missing_reason:
                f, ev = self._create_finding(
                    ctx,
                    seq_index=seq,
                    check_id="AUTH-NO-LOCKOUT",
                    title=f"Missing Failed-Login Lockout / Brute-Force Protection on {engine.upper()}",
                    cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
                    cwe="CWE-307",
                    affected_component="Account Lockout / Throttling Controls",
                    description=f"Account lockout or failed-login throttling is not enforced: {lockout_missing_reason}.",
                    impact="Attackers can perform sustained online credential guessing without automatic lockout.",
                    evidence_text=lockout_missing_reason,
                    reproduction_steps=["Inspect failed-login lockout plugins/profiles on the database instance."],
                    poc=lockout_missing_reason,
                    root_cause="Default database configuration lacks failed-attempt throttling or lockout policy.",
                    remediation="Enable connection_control / FAILED_LOGIN_ATTEMPTS / CHECK_POLICY=ON with alerting.",
                )
                findings.append(f)
                evidence_items.append(ev)
                seq += 1
        elif engine != "sqlite":
            skipped += 1
            skip_reasons.append(
                "Internal user account & password-policy enumeration skipped (no authenticated session or insufficient privileges)."
            )

        # 4. Exposed credentials in approved configuration files / connection strings (+ Check #12 reused secrets via SHA-256)
        cred_patterns = [re.compile(p) for p in rules.get("credential_file_patterns", [])]
        raw_secret_extract_re = re.compile(r"(?i)(?:password|passwd|pwd|db_pass|db_password|secret)\s*[:=]\s*[\"']?([^\s\"';]+)[\"']?|://[^:\s/@]+:([^@\s]+)@")
        exposed_hits: list[str] = []
        secret_hashes: dict[str, list[str]] = {}
        for fpath_str in ctx.target.config_files + ctx.target.source_code_paths:
            p = Path(fpath_str)
            if p.exists() and p.is_file():
                passed += 1
                text = p.read_text(encoding="utf-8", errors="replace")
                for line_no, line in enumerate(text.splitlines(), 1):
                    if any(rx.search(line) for rx in cred_patterns):
                        # Never record raw plaintext secret! Redact before storing evidence.
                        exposed_hits.append(f"{p.name}:{line_no}: {SecretRedactor.redact_text(line.strip())}")
                        for m in raw_secret_extract_re.finditer(line):
                            sec = m.group(1) or m.group(2) or ""
                            if sec and sec != "[REDACTED]":
                                h = hashlib.sha256(sec.encode("utf-8")).hexdigest()[:12]
                                secret_hashes.setdefault(h, []).append(f"{p.name}:{line_no}")

        reused_groups = [locs for locs in secret_hashes.values() if len(set(loc.split(":")[0] for loc in locs)) > 1 or len(locs) > 1]
        if reused_groups:
            f, ev = self._create_finding(
                ctx,
                seq_index=seq,
                check_id="AUTH-REUSED-CREDENTIALS",
                title="Reused Database Credentials Detected Across Evidence Sources",
                cvss_vector="CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N",
                cwe="CWE-798",
                affected_component="Approved Config / Source Artifacts",
                description="Identical database secret digests appeared across multiple connection definitions or files.",
                impact="Exposure of a single component compromises multiple database targets/services.",
                evidence_text=f"Duplicate secret fingerprint locations (secrets never logged): {reused_groups[:10]}",
                reproduction_steps=["Compare SHA-256 digests of redacted credential entries across approved configs."],
                poc=f"Reused secret occurrences: {len(reused_groups)}",
                root_cause="Shared static passwords provisioned across multiple services/configs.",
                remediation="Rotate credentials immediately and assign unique per-service secrets.",
            )
            findings.append(f)
            evidence_items.append(ev)
            seq += 1

        if exposed_hits:
            f, ev = self._create_finding(
                ctx,
                seq_index=seq,
                check_id="AUTH-EXPOSED-CREDS",
                title="Exposed Database Credentials / Connection Strings in Approved Configuration Files",
                cvss_vector="CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
                cwe="CWE-798",
                affected_component="Configuration / Application Connection Strings",
                description="Plaintext database credentials or connection URIs with embedded passwords were discovered in approved files.",
                impact="Anyone with read access to configuration or source files gains direct database access.",
                evidence_text="\n".join(exposed_hits[:20]) + "\n(Plaintext secrets masked as [REDACTED] by policy)",
                reproduction_steps=["Inspect approved configuration and application files for DSN/password keys."],
                poc=f"Detected {len(exposed_hits)} credential exposure indicator(s) (secrets redacted).",
                root_cause="Database credentials stored in plaintext config files rather than a secrets manager.",
                remediation="Move credentials to an encrypted secrets manager / vault and rotate all exposed passwords.",
            )
            findings.append(f)
            evidence_items.append(ev)
            seq += 1

        # 5. Controlled Default Account / Password Spray Testing (strictly gated & lockout protected!)
        default_accounts = eng_rules.get("default_accounts", [])
        if ctx.safety_options.allow_password_spray and default_accounts and ctx.target.host not in ("config-only", "cloud-metadata"):
            ctx.safety_guard.require_intrusive_authorization("controlled_password_spray")
            target_key = self._target_label(ctx)
            for acct in default_accounts:
                uname = str(acct.get("username", ""))
                for candidate_pw in acct.get("common_empty_or_weak", []):
                    can_try, stop_reason = ctx.safety_guard.lockout_guard.can_attempt(target_key, uname)
                    if not can_try:
                        skip_reasons.append(stop_reason)
                        break
                    passed += 1
                    ok, msg = ctx.connector.attempt_login(uname, candidate_pw)
                    ctx.safety_guard.lockout_guard.record_attempt(
                        target_key, uname, success=ok, server_message=msg
                    )
                    ctx.safety_guard.audit.record(
                        "controlled_credential_test",
                        target=target_key,
                        username=uname or "<anonymous>",
                        success=ok,
                    )
                    if ok:
                        f, ev = self._create_finding(
                            ctx,
                            seq_index=seq,
                            check_id="AUTH-DEFAULT-CREDS",
                            title=f"Default / Weak Database Credential Verified for Account '{uname or '<anonymous>'}'",
                            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                            cwe="CWE-798",
                            affected_component=f"Account '{uname or '<anonymous>'}'",
                            description=(
                                f"Controlled credential verification succeeded for account '{uname or '<anonymous>'}' "
                                "using a default or weak password (password redacted)."
                            ),
                            impact="Immediate unauthorized database access using known default credentials.",
                            evidence_text=f"Account='{uname or '<anonymous>'}', Password='[REDACTED]', ServerReply='{SecretRedactor.redact_text(msg)}'",
                            reproduction_steps=[
                                f"Authenticate to {target_key} as '{uname or '<anonymous>'}' using authorized vault/test credential."
                            ],
                            poc=f"Successful controlled login for account '{uname or '<anonymous>'}' (secret redacted).",
                            root_cause="Default installation account retained with factory/weak password.",
                            remediation="Disable/remove unused default accounts and enforce strong unique passwords.",
                        )
                        findings.append(f)
                        evidence_items.append(ev)
                        seq += 1
                        break
        elif not ctx.safety_options.allow_password_spray and engine != "sqlite":
            skipped += 1
            skip_reasons.append(
                "Controlled password spraying not executed (requires explicit --allow-spray and --confirm-authorized)."
            )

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
            summary=f"Authentication assessment completed ({passed} checks, {len(findings)} finding(s), {skipped} skipped).",
        )
