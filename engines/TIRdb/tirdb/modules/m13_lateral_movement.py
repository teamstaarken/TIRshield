"""M13: Database Lateral Movement & Connected-System Exposure module."""

from __future__ import annotations

from typing import Any

from ..core.models import ModuleExecutionResult, ValidationStatus
from .base import AssessmentContext, BaseSecurityModule


class LateralMovementModule(BaseSecurityModule):
    module_id = "M13"
    module_key = "lateral_movement"
    module_name = "Database Lateral Movement & Connected-System Exposure"
    test_description = (
        "Identify database links, linked servers, FDW wrappers, stored external credentials, "
        "shared service accounts across targets, and exposure pathways to connected systems."
    )

    def execute(self, ctx: AssessmentContext) -> ModuleExecutionResult:
        return self._run_timed(ctx, self._execute_impl)

    def _execute_impl(self, ctx: AssessmentContext) -> ModuleExecutionResult:
        ctx.safety_guard.check_active()
        linked = list(ctx.snapshot.linked_systems)
        findings = []
        evidence_items = []
        attack_paths: list[dict[str, Any]] = []
        passed = 1
        seq = 1

        # 1. Database Links / Linked Servers / FDWs / FEDERATED connections
        if linked:
            for item in linked:
                passed += 1
                ltype = str(item.get("type", "db_link"))
                lname = str(item.get("name", "unnamed"))
                dest = str(item.get("host") or item.get("data_source") or item.get("options") or "external-system")
                remote_user = str(item.get("username") or item.get("remote_login") or "")
                path_desc = f"{self._target_label(ctx)} --[{ltype}:{lname}]--> {dest}"
                attack_paths.append(
                    {
                        "source": self._target_label(ctx),
                        "target": dest,
                        "mechanism": ltype,
                        "link_name": lname,
                        "uses_stored_credential": bool(remote_user),
                    }
                )
                f, ev = self._create_finding(
                    ctx,
                    seq_index=seq,
                    check_id="LAT-LINKED-SYSTEM",
                    title=f"Connected External System Exposure via {ltype}: '{lname}'",
                    cvss_vector="CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:C/C:H/I:L/A:N",
                    cwe="CWE-269",
                    affected_component=f"{ltype}:{lname} -> {dest}",
                    description=(
                        f"Database link `{lname}` ({ltype}) connects this instance to `{dest}`"
                        + (f" using stored remote identity `{remote_user}`." if remote_user else ".")
                    ),
                    impact="Compromise of this database instance provides a lateral movement pivot into connected databases or enterprise systems.",
                    evidence_text=f"Link metadata: {item}\nExposure path: {path_desc}",
                    reproduction_steps=["Inspect linked servers / DB links / Foreign Data Wrappers in read-only catalog views."],
                    poc=path_desc,
                    root_cause="Cross-database links configured with persistent remote login mappings or broad access.",
                    remediation="Remove unused DB links/linked servers, avoid shared high-privilege remote logins, and enforce strict RPC/network segmentation.",
                    validation_status=ValidationStatus.CONFIRMED,
                    evidence_payload=item,
                )
                findings.append(f)
                evidence_items.append(ev)
                seq += 1

        # 1b. External enterprise integrations (LDAP/AD/HTTP/Cloud extensions)
        if ctx.snapshot.configuration.get("ldap_plugin_active"):
            passed += 1
            attack_paths.append(
                {
                    "source": self._target_label(ctx),
                    "target": "Enterprise LDAP/Active Directory",
                    "mechanism": "ldap_auth_integration",
                }
            )
            f, ev = self._create_finding(
                ctx,
                seq_index=seq,
                check_id="LAT-ENTERPRISE-INTEGRATION",
                title="Database Connected to Enterprise Directory (LDAP/AD) Integration",
                cvss_vector="CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:C/C:L/I:L/A:N",
                cwe="CWE-284",
                affected_component="LDAP Authentication Plugin",
                description="Database integrates directly with external enterprise directory services; verify bind credentials and LDAPS TLS enforcement.",
                impact="Compromised DB server configuration or cleartext LDAP bind exposes directory credentials.",
                evidence_text="ldap_plugin_active=True",
                reproduction_steps=["Inspect active directory/LDAP authentication plugin parameters."],
                poc="LDAP integration active",
                root_cause="External directory integration active.",
                remediation="Enforce LDAPS (TLS) with least-privilege read-only bind account.",
                validation_status=ValidationStatus.SUSPECTED,
                confidence="Low",
            )
            findings.append(f)
            evidence_items.append(ev)
            seq += 1

        # 2. Shared service accounts across multiple targets in the engagement
        if len(ctx.all_snapshots) > 1 and ctx.snapshot.users:
            passed += 1
            local_users = {
                str(u.get("username", "")).lower()
                for u in ctx.snapshot.users
                if str(u.get("username", "")).lower()
                not in ("root", "postgres", "sa", "sys", "system", "mysql.sys", "mysql.session", "")
            }
            current_key = self._target_label(ctx)
            for other_key, other_snap in ctx.all_snapshots.items():
                if other_key == current_key:
                    continue
                other_users = {str(u.get("username", "")).lower() for u in other_snap.users}
                shared = sorted(local_users & other_users)
                if shared:
                    attack_paths.append(
                        {
                            "source": current_key,
                            "target": other_key,
                            "mechanism": "shared_service_account",
                            "accounts": shared,
                        }
                    )
                    f, ev = self._create_finding(
                        ctx,
                        seq_index=seq,
                        check_id="LAT-SHARED-ACCOUNT",
                        title=f"Shared Database Accounts Reused Across Multiple Instances ({', '.join(shared)})",
                        cvss_vector="CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:C/C:H/I:L/A:N",
                        cwe="CWE-798",
                        affected_component=f"Accounts {', '.join(shared)} shared with {other_key}",
                        description=f"Account(s) `{', '.join(shared)}` appear on both `{current_key}` and `{other_key}`, indicating potential lateral credential reuse.",
                        impact="Compromising one database credential may unlock access across connected database environments.",
                        evidence_text=f"Source={current_key}, Peer={other_key}, SharedAccounts={shared}",
                        reproduction_steps=["Cross-reference database user inventories across engagement targets."],
                        poc=f"{current_key} <-> {other_key} via {shared}",
                        root_cause="Identical service accounts and credentials provisioned across multiple databases.",
                        remediation="Provision unique, per-database service identities with distinct rotated credentials.",
                        validation_status=ValidationStatus.SUSPECTED,
                        confidence="Medium",
                    )
                    findings.append(f)
                    evidence_items.append(ev)
                    seq += 1

        if not linked and len(ctx.all_snapshots) <= 1:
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
                summary="No database links, linked servers, FDWs, or cross-instance lateral movement paths detected.",
            )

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
            summary=f"Lateral movement assessment identified {len(attack_paths)} exposure pathway(s) and {len(findings)} finding(s).",
        )
