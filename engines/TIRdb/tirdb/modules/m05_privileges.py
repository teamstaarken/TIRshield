"""M5: Database Users, Roles & Attack-Path Intelligence Engine (Confirmed vs Theoretical Chains & Minimum Cut Remediation)."""

from __future__ import annotations

import re
from collections import Counter, deque
from typing import Any

from ..core.models import ModuleExecutionResult, Severity, ValidationStatus
from .base import AssessmentContext, BaseSecurityModule

_DYN_SQL_RE = re.compile(
    r"(?i)(?:EXECUTE\s+IMMEDIATE|PREPARE\s+\w+\s+FROM|EXEC\s*\(\s*@|sp_executesql.*?\+|EXECUTE\s+.*?\|\|)"
)
_SENSITIVE_COL_TOKENS = ("password", "secret", "token", "ssn", "aadhaar", "pan", "card", "cvv", "salary", "hash")
_DANGEROUS_EXT_TOKENS = ("plperl", "plpython", "xp_cmdshell", "ole automation", "sys_exec", "udf", "dblink", "fdw")


def _compute_minimum_permission_changes(paths: list[dict[str, Any]]) -> list[str]:
    """Greedy Minimum Hitting Set computing the smallest set of permission changes that breaks all discovered chains."""
    remaining = [p for p in paths if p.get("remediation_actions")]
    cuts: list[str] = []
    while remaining:
        counts: Counter[str] = Counter()
        for p in remaining:
            for act in set(p["remediation_actions"]):
                counts[act] += 1
        if not counts:
            break
        best_action, _ = counts.most_common(1)[0]
        cuts.append(best_action)
        remaining = [p for p in remaining if best_action not in p["remediation_actions"]]
    return cuts


class PrivilegeEscalationModule(BaseSecurityModule):
    module_id = "M05"
    module_key = "privileges"
    module_name = "Database Users, Roles & Privilege Escalation"
    test_description = (
        "Analyze initial access, inherited roles, object ACLs, dangerous routines/extensions, cross-DB trust, "
        "and connected systems to isolate Confirmed vs Theoretical attack paths with minimum permission cut sets."
    )

    def execute(self, ctx: AssessmentContext) -> ModuleExecutionResult:
        return self._run_timed(ctx, self._execute_impl)

    def _execute_impl(self, ctx: AssessmentContext) -> ModuleExecutionResult:
        ctx.safety_guard.check_active()
        engine = (ctx.snapshot.engine or ctx.target.database_type).lower()

        if engine == "sqlite":
            perms = ctx.snapshot.configuration.get("file_permissions", {})
            passed = 1
            findings = []
            evidence_items = []
            if perms.get("world_writable") or perms.get("world_readable"):
                f, ev = self._create_finding(
                    ctx,
                    seq_index=1,
                    check_id="PRIV-SQLITE-ACL",
                    title="SQLite Database File Has Excessive OS File Permissions",
                    cvss_vector="CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
                    cwe="CWE-732",
                    affected_component=ctx.target.sqlite_path or ctx.snapshot.database_name,
                    description=(
                        f"SQLite file permissions expose access (world_readable={perms.get('world_readable')}, "
                        f"world_writable={perms.get('world_writable')}, mode={perms.get('octal_mode', 'ACL')})."
                    ),
                    impact="Low-privilege OS users can read or tamper with the embedded database directly.",
                    evidence_text=str(perms),
                    reproduction_steps=["Inspect OS ACL / POSIX file permissions on SQLite file."],
                    poc=str(perms),
                    root_cause="Overly permissive OS file permissions assigned to SQLite file.",
                    remediation="Restrict SQLite file permissions to service account only (chmod 600 / strict Windows ACL).",
                    minimum_permission_changes=[f"chmod 600 {ctx.target.sqlite_path or 'database.sqlite'}"],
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
                summary=f"SQLite OS permission boundary evaluated ({len(findings)} finding(s)).",
            )

        if not ctx.snapshot.users and not ctx.snapshot.privileges:
            return ModuleExecutionResult(
                module_id=self.module_id,
                module_name=self.module_name,
                target=self._target_label(ctx),
                test_description=self.test_description,
                status="Skipped",
                tests_passed=0,
                tests_skipped=1,
                skip_reasons=[
                    "User/role enumeration requires an authenticated database session or sufficient catalog read permissions."
                ],
                summary="Skipped: no user/privilege metadata available in current profile.",
            )

        findings = []
        evidence_items = []
        attack_paths: list[dict[str, Any]] = []
        passed = 0
        seq = 1

        # 1. Superuser / DBA / Excessive privileges & Application Accounts holding admin rights
        passed += 1
        superusers = [u for u in ctx.snapshot.users if u.get("is_superuser")]
        app_admins = [
            u["username"]
            for u in superusers
            if any(tok in str(u.get("username", "")).lower() for tok in ("app", "web", "api", "service", "svc", "report"))
        ]
        if app_admins:
            cuts = [f"REVOKE SUPERUSER / DBA ROLE FROM {acct}; GRANT minimal schema CRUD only." for acct in app_admins]
            f, ev = self._create_finding(
                ctx,
                seq_index=seq,
                check_id="PRIV-APP-ADMIN",
                title="Application / Service Accounts Assigned Superuser or DBA Privileges",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
                cwe="CWE-250",
                affected_component=f"Accounts: {', '.join(app_admins)}",
                description=f"Non-administrative application/service accounts possess superuser/DBA privileges: {', '.join(app_admins)}.",
                impact="Any SQL injection or credential leak in the application yields total administrative database compromise.",
                evidence_text=f"Superuser accounts matching application/service pattern: {app_admins}",
                reproduction_steps=["Enumerate database users and inspect superuser/sysadmin/root role flags."],
                poc=f"Application superusers: {', '.join(app_admins)}",
                root_cause="Principle of least privilege violated during application database provisioning.",
                remediation="Revoke superuser/DBA roles from application accounts and grant minimal schema-level CRUD rights.",
                minimum_permission_changes=cuts,
                confidence_score=0.95,
            )
            findings.append(f)
            evidence_items.append(ev)
            seq += 1

        non_builtin_supers = [
            u["username"]
            for u in superusers
            if str(u.get("username", "")).lower()
            not in ("root", "postgres", "sa", "sys", "system", "mysql.sys", "mysql.session")
        ]
        if non_builtin_supers:
            f, ev = self._create_finding(
                ctx,
                seq_index=seq,
                check_id="PRIV-EXCESSIVE-SUPER",
                title="Unnecessary Non-Standard Superuser / DBA Accounts Present",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
                cwe="CWE-269",
                affected_component=", ".join(non_builtin_supers),
                description=f"Additional superuser/DBA accounts identified: {', '.join(non_builtin_supers)}.",
                impact="Broadens administrative blast radius and violates least-privilege governance.",
                evidence_text=f"Superusers: {[u.get('username') for u in superusers]}",
                reproduction_steps=["Query user/role tables for superuser flags."],
                poc=f"Extra superusers: {', '.join(non_builtin_supers)}",
                root_cause="Administrative roles granted broadly across user or service accounts.",
                remediation="Audit and downgrade unnecessary superuser accounts to scoped roles.",
                minimum_permission_changes=[f"Downgrade account '{u}' to non-superuser scoped role." for u in non_builtin_supers],
                confidence_score=0.92,
            )
            findings.append(f)
            evidence_items.append(ev)
            seq += 1

        # 2. Dangerous individual privileges
        passed += 1
        dangerous_holders: list[str] = []
        for u in ctx.snapshot.users:
            uname = str(u.get("username", ""))
            if uname.lower() in ("root", "postgres", "sa", "sys", "system", "mysql.sys", "mysql.session"):
                continue
            reasons = []
            if u.get("file_priv"):
                reasons.append("FILE")
            if u.get("grant_priv"):
                reasons.append("GRANT_OPTION")
            if u.get("shutdown_priv"):
                reasons.append("SHUTDOWN")
            if u.get("can_create_role"):
                reasons.append("CREATEROLE")
            if u.get("bypass_rls"):
                reasons.append("BYPASSRLS")
            if reasons:
                dangerous_holders.append(f"{uname} ({', '.join(reasons)})")
        if dangerous_holders:
            f, ev = self._create_finding(
                ctx,
                seq_index=seq,
                check_id="PRIV-DANGEROUS-GRANTS",
                title="Non-Admin Database Accounts Hold Dangerous Privileges",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
                cwe="CWE-269",
                affected_component="; ".join(dangerous_holders[:10]),
                description="Non-admin users hold high-risk capabilities such as FILE, GRANT OPTION, CREATEROLE, or BYPASSRLS.",
                impact="Enables unauthorized privilege escalation, row-level security bypass, or server file access.",
                evidence_text="\n".join(dangerous_holders),
                reproduction_steps=["Inspect user privilege flags via authenticated connector."],
                poc="; ".join(dangerous_holders[:5]),
                root_cause="Overly broad global/system privileges granted to non-DBA accounts.",
                remediation="Revoke FILE, GRANT OPTION, CREATEROLE, and BYPASSRLS from non-admin principals.",
                confidence_score=0.92,
            )
            findings.append(f)
            evidence_items.append(ev)
            seq += 1

        # 2b. PUBLIC / default role permissions & cross-database grants
        passed += 1
        public_grants = [p for p in ctx.snapshot.privileges if p.get("type") == "public_grant"]
        if public_grants:
            f, ev = self._create_finding(
                ctx,
                seq_index=seq,
                check_id="PRIV-PUBLIC-ROLE-GRANTS",
                title="Excessive Permissions Granted to PUBLIC / Default Role",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N",
                cwe="CWE-276",
                affected_component="PUBLIC / default role",
                description=f"Default `PUBLIC` role holds explicit privileges on non-system objects/permissions: {public_grants[:10]}.",
                impact="Any newly created or low-privilege database user automatically inherits PUBLIC grants.",
                evidence_text=str(public_grants[:15]),
                reproduction_steps=["Audit `information_schema.role_table_grants` / `sys.server_permissions` for PUBLIC."],
                poc=str(public_grants[0]),
                root_cause="Default PUBLIC permissions not revoked upon schema/object creation.",
                remediation="Revoke excessive grants from PUBLIC and assign permissions to explicit least-privilege roles.",
                minimum_permission_changes=["REVOKE ALL ON SCHEMA public FROM PUBLIC;"],
                confidence_score=0.90,
            )
            findings.append(f)
            evidence_items.append(ev)
            seq += 1

        cross_db = [p for p in ctx.snapshot.privileges if p.get("type") == "cross_db_grant"]
        if cross_db:
            f, ev = self._create_finding(
                ctx,
                seq_index=seq,
                check_id="PRIV-CROSS-DB-ACCESS",
                title="Broad Cross-Database Grants Configured",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N",
                cwe="CWE-269",
                affected_component=", ".join(str(c.get("database")) for c in cross_db[:10]),
                description=f"Database accounts hold cross-database privileges across {len(cross_db)} schema entries.",
                impact="Compromise of one application account grants lateral access across adjacent databases.",
                evidence_text=str(cross_db[:15]),
                reproduction_steps=["Query cross-database grants across database privilege catalog tables."],
                poc=str(cross_db[0]),
                root_cause="Multiple schemas granted to shared account.",
                remediation="Isolate database accounts to a single dedicated schema per application.",
                minimum_permission_changes=[f"Revoke cross-database access to '{c.get('database')}' from shared accounts." for c in cross_db[:5]],
                confidence_score=0.90,
            )
            findings.append(f)
            evidence_items.append(ev)
            seq += 1

        # 3. Attack-Path Intelligence Engine (7-stage feasibility graph, Confirmed vs Theoretical separation)
        passed += 1
        graph: dict[str, list[dict[str, Any]]] = {}
        terminal_targets: set[str] = {str(u["username"]) for u in superusers}
        terminal_targets.update({"DBA_SUPERUSER", "OS_FILE_ACCESS", "OS_EXEC_CAPABILITY"})

        def _add_edge(
            src: str,
            dst: str,
            *,
            stage: str,
            mechanism: str,
            confirmed: bool,
            remediation_action: str,
        ) -> None:
            graph.setdefault(src, []).append(
                {
                    "to": dst,
                    "stage": stage,
                    "mechanism": mechanism,
                    "confirmed": confirmed,
                    "remediation_action": remediation_action,
                }
            )

        sensitive_objs = [
            f"{o.get('schema', 'public')}.{o.get('table', '')}.{o.get('column', '')}"
            for o in ctx.snapshot.sensitive_columns
            if any(tok in str(o.get("column", "")).lower() for tok in _SENSITIVE_COL_TOKENS)
        ]

        # Map users -> direct dangerous privileges, object access, extensions & connected systems
        for u in ctx.snapshot.users:
            uname = str(u.get("username", ""))
            if not uname:
                continue
            if u.get("can_create_role"):
                _add_edge(
                    uname,
                    "DBA_SUPERUSER",
                    stage="role_manipulation",
                    mechanism="CREATEROLE allows altering or joining privileged role memberships",
                    confirmed=True,
                    remediation_action=f"ALTER ROLE {uname} NOCREATEROLE;",
                )
            if u.get("grant_priv"):
                _add_edge(
                    uname,
                    "DBA_SUPERUSER",
                    stage="privilege_delegation",
                    mechanism="GRANT OPTION permits recursive privilege escalation",
                    confirmed=True,
                    remediation_action=f"REVOKE GRANT OPTION ON *.* FROM '{uname}';",
                )
            if u.get("file_priv"):
                _add_edge(
                    uname,
                    "OS_FILE_ACCESS",
                    stage="privileged_capability",
                    mechanism="FILE privilege permits host filesystem read/write",
                    confirmed=True,
                    remediation_action=f"REVOKE FILE ON *.* FROM '{uname}';",
                )
            if u.get("bypass_rls") and sensitive_objs:
                tgt_node = f"SENSITIVE_OBJECTS ({sensitive_objs[0]})"
                terminal_targets.add(tgt_node)
                _add_edge(
                    uname,
                    tgt_node,
                    stage="sensitive_object_access",
                    mechanism="BYPASSRLS bypasses row-level access controls on sensitive columns",
                    confirmed=True,
                    remediation_action=f"ALTER ROLE {uname} NOBYPASSRLS;",
                )

        # Role inheritance edges (Confirmed via catalog membership query)
        for priv in ctx.snapshot.privileges:
            ptype = priv.get("type", "")
            if ptype == "role_membership":
                member = str(priv.get("member", ""))
                role = str(priv.get("role", ""))
                if member and role:
                    _add_edge(
                        member,
                        role,
                        stage="role_inheritance",
                        mechanism=f"Inherited role membership '{member}' -> '{role}'",
                        confirmed=True,
                        remediation_action=f"REVOKE {role} FROM {member};",
                    )
            elif priv.get("is_grantable"):
                grantee = str(priv.get("grantee", ""))
                if grantee:
                    _add_edge(
                        grantee,
                        "DBA_SUPERUSER",
                        stage="grantable_privilege",
                        mechanism=f"Grantable privilege '{priv.get('privilege')}'",
                        confirmed=True,
                        remediation_action=f"REVOKE GRANT OPTION FOR {priv.get('privilege')} FROM {grantee};",
                    )
            elif ptype == "cross_db_grant":
                usr = str(priv.get("user", ""))
                dbn = str(priv.get("database", ""))
                node = f"CROSS_DB:{dbn}"
                terminal_targets.add(node)
                if usr:
                    _add_edge(
                        usr,
                        node,
                        stage="cross_db_trust",
                        mechanism=f"Cross-database grant on '{dbn}'",
                        confirmed=True,
                        remediation_action=f"REVOKE ALL PRIVILEGES ON {dbn}.* FROM '{usr}';",
                    )

        # PUBLIC schema & object permissions
        if public_grants:
            pub_node = "PUBLIC_ROLE_ACCESS"
            if sensitive_objs:
                tgt_sens = f"SENSITIVE_OBJECTS ({sensitive_objs[0]})"
                terminal_targets.add(tgt_sens)
                _add_edge(
                    pub_node,
                    tgt_sens,
                    stage="object_permission",
                    mechanism="PUBLIC role inherits table/schema grants touching sensitive schema",
                    confirmed=True,
                    remediation_action="REVOKE ALL ON PUBLIC SCHEMA TABLES FROM PUBLIC;",
                )
            for u in ctx.snapshot.users:
                if not u.get("is_superuser"):
                    _add_edge(
                        str(u.get("username", "")),
                        pub_node,
                        stage="implicit_role",
                        mechanism="All database principals implicitly belong to PUBLIC role",
                        confirmed=True,
                        remediation_action="REVOKE excessive privileges from PUBLIC role.",
                    )

        # Dangerous procedures / extensions (Confirmed if dynamic SQL / OS ext active; Theoretical if DEFINER body unverified)
        dangerous_exts = [
            p for p in ctx.snapshot.procedures_and_extensions
            if any(tok in f"{p.get('name', '')} {p.get('kind', '')}".lower() for tok in _DANGEROUS_EXT_TOKENS)
        ]
        definer_procs = [
            p for p in ctx.snapshot.procedures_and_extensions
            if str(p.get("security_type", "")).upper() == "DEFINER"
        ]
        for dp in definer_procs[:5]:
            dp_name = str(dp.get("name", "unknown_proc"))
            dp_sql = str(dp.get("sql", ""))
            # Only Confirmed if unsafe dynamic SQL in DEFINER proc is verified; otherwise Theoretical!
            is_definer_confirmed = bool(dp_sql and _DYN_SQL_RE.search(dp_sql))
            target_goal = "DBA_SUPERUSER" if is_definer_confirmed else f"THEORETICAL_DEFINER:{dp_name}"
            if not is_definer_confirmed:
                terminal_targets.add(target_goal)
            for u in ctx.snapshot.users:
                if not u.get("is_superuser"):
                    _add_edge(
                        str(u.get("username", "")),
                        target_goal,
                        stage="dangerous_procedure",
                        mechanism=(
                            f"DEFINER routine '{dp_name}' contains dynamic SQL concatenation"
                            if is_definer_confirmed
                            else f"DEFINER routine '{dp_name}' present without confirmed caller EXECUTE abuse proof"
                        ),
                        confirmed=is_definer_confirmed,
                        remediation_action=f"ALTER ROUTINE {dp_name} SQL SECURITY INVOKER; REVOKE EXECUTE FROM PUBLIC;",
                    )

        if dangerous_exts:
            for de in dangerous_exts[:4]:
                de_name = str(de.get("name", "ext"))
                _add_edge(
                    "DBA_SUPERUSER",
                    "OS_EXEC_CAPABILITY",
                    stage="os_extension",
                    mechanism=f"Privileged extension/UDF '{de_name}' bridges DB control to OS execution",
                    confirmed=True,
                    remediation_action=f"DROP EXTENSION / UDF '{de_name}' and restrict extension creation.",
                )

        # Connected-system exposure (Linked servers / FDWs / DB links)
        for conn_item in ctx.snapshot.procedures_and_extensions:
            kind = str(conn_item.get("kind", "")).lower()
            if kind in ("fdw_mapping", "linked_server", "db_link", "federated_server"):
                srv = str(conn_item.get("server") or conn_item.get("name") or "remote_system")
                mapped_user = str(conn_item.get("user") or conn_item.get("mapped_user") or "")
                conn_node = f"CONNECTED_SYSTEM:{srv}"
                terminal_targets.add(conn_node)
                if mapped_user and any(str(u.get("username", "")) == mapped_user for u in ctx.snapshot.users):
                    _add_edge(
                        mapped_user,
                        conn_node,
                        stage="connected_system",
                        mechanism=f"Active external system link '{srv}' mapped directly from '{mapped_user}'",
                        confirmed=True,
                        remediation_action=f"DROP USER MAPPING / Revoke link access to '{srv}' for '{mapped_user}'.",
                    )
                else:
                    # Remote permissions unverified -> Theoretical lateral exposure
                    _add_edge(
                        "DBA_SUPERUSER",
                        conn_node,
                        stage="connected_system",
                        mechanism=f"External link '{srv}' exposed subject to remote credential/permission validation",
                        confirmed=False,
                        remediation_action=f"Audit & restrict remote permissions on linked target '{srv}'.",
                    )

        # Enumerate paths from Initial Access Conditions
        initial_accounts = [str(u["username"]) for u in ctx.snapshot.users if not u.get("is_superuser")]
        cred_user = str(ctx.credentials.get("username", ""))
        if cred_user and cred_user not in initial_accounts:
            initial_accounts.insert(0, cred_user)
        # Also include app superuser accounts as initial conditions if compromised -> connected system/OS
        for app_u in app_admins:
            if app_u not in initial_accounts:
                initial_accounts.append(app_u)

        confirmed_paths: list[dict[str, Any]] = []
        theoretical_paths: list[dict[str, Any]] = []
        seen_signatures: set[tuple[str, ...]] = set()

        for start in initial_accounts:
            if not start:
                continue
            queue: deque[tuple[str, list[str], list[dict[str, Any]]]] = deque([(start, [start], [])])
            while queue:
                curr, path_nodes, path_edges = queue.popleft()
                if len(path_nodes) > 6:
                    continue
                for edge in graph.get(curr, []):
                    nxt = str(edge["to"])
                    if nxt in path_nodes:
                        continue
                    new_nodes = path_nodes + [nxt]
                    new_edges = path_edges + [edge]
                    if nxt in terminal_targets and nxt != start:
                        sig = tuple(new_nodes)
                        if sig in seen_signatures:
                            continue
                        seen_signatures.add(sig)
                        all_confirmed = all(bool(e["confirmed"]) for e in new_edges)
                        actions = [str(e["remediation_action"]) for e in new_edges]
                        chain_desc = f"{' -> '.join(new_nodes)} ({'; '.join(e['mechanism'] for e in new_edges)})"
                        path_rec = {
                            "source": start,
                            "target": nxt,
                            "path": new_nodes,
                            "stages": [e["stage"] for e in new_edges],
                            "edges": new_edges,
                            "feasibility": "Confirmed" if all_confirmed else "Theoretical",
                            "technically_feasible": all_confirmed,
                            "remediation_actions": actions,
                            "summary_line": chain_desc,
                        }
                        attack_paths.append(path_rec)
                        if all_confirmed:
                            confirmed_paths.append(path_rec)
                        else:
                            theoretical_paths.append(path_rec)
                    else:
                        queue.append((nxt, new_nodes, new_edges))

        if confirmed_paths:
            confirmed_cuts = _compute_minimum_permission_changes(confirmed_paths)
            f, ev = self._create_finding(
                ctx,
                seq_index=seq,
                check_id="PRIV-ESCALATION-PATH",
                title="Confirmed Privilege Escalation Attack Path Identified",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N",
                cvss4_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:H/SI:H/SA:N",
                cwe="CWE-269",
                affected_component="Role Inheritance, Privilege & Routine Attack Graph",
                description=(
                    f"Attack-path engine verified {len(confirmed_paths)} technically feasible privilege escalation path(s) "
                    "using active role inheritance, dangerous privileges, or vulnerable routines/links."
                ),
                impact="Low-privilege or application account compromise enables confirmed escalation to DBA, OS execution, or connected systems.",
                evidence_text="\n".join(p["summary_line"] for p in confirmed_paths[:12]),
                reproduction_steps=[
                    "Enumerate initial principals, role membership edges, dangerous procedure definitions, and external links.",
                    "Confirm reachability across verified active permission edges without altering roles.",
                ],
                poc=confirmed_paths[0]["summary_line"],
                root_cause="Unconstrained role inheritance chains, dynamic DEFINER routines, or unrestricted privileges.",
                remediation="Apply the calculated Minimum Permission Change set to sever every verified escalation path.",
                validation_status=ValidationStatus.CONFIRMED,
                confidence="High",
                confidence_score=0.93,
                minimum_permission_changes=confirmed_cuts,
                evidence_payload={"attack_paths": confirmed_paths, "minimum_permission_changes": confirmed_cuts},
            )
            findings.append(f)
            evidence_items.append(ev)
            seq += 1

        if theoretical_paths:
            theo_cuts = _compute_minimum_permission_changes(theoretical_paths)
            f, ev = self._create_finding(
                ctx,
                seq_index=seq,
                check_id="PRIV-THEORETICAL-ATTACK-PATH",
                title="Theoretical / Unverified Privilege Escalation Chain Requires Validation",
                cvss_vector="CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:N",
                severity=Severity.MEDIUM,
                cwe="CWE-269",
                affected_component="Conditional DEFINER Routines / Connected Systems Graph",
                description=(
                    f"Attack-path engine identified {len(theoretical_paths)} theoretical escalation chain(s) where "
                    "one or more edges depend on unverified routine source, caller grants, or remote linked-server ACLs. "
                    "Not reported as confirmed exploitation."
                ),
                impact="Potential lateral or upward privilege exposure if unverified configuration conditions permit abuse.",
                evidence_text="\n".join(p["summary_line"] for p in theoretical_paths[:12]),
                reproduction_steps=[
                    "Manually inspect flagged DEFINER routine bodies or remote linked-server user mappings.",
                ],
                poc=theoretical_paths[0]["summary_line"],
                root_cause="Unverified privilege boundary across conditional routines or external links.",
                remediation="Validate and harden flagged routine/link boundaries using minimal permission changes.",
                validation_status=ValidationStatus.SUSPECTED,
                confidence="Low",
                confidence_score=0.45,
                minimum_permission_changes=theo_cuts,
                evidence_payload={"attack_paths": theoretical_paths, "minimum_permission_changes": theo_cuts},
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
            attack_paths=attack_paths,
            summary=(
                f"Privilege attack-path engine evaluated {len(ctx.snapshot.users)} user(s); "
                f"{len(confirmed_paths)} confirmed and {len(theoretical_paths)} theoretical path(s)."
            ),
        )
