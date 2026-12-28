"""M11: Network Exposure & Database Connectivity Testing module."""

from __future__ import annotations

from ..core.models import ExposureScope, ModuleExecutionResult
from ..discovery.scanner import classify_exposure
from .base import AssessmentContext, BaseSecurityModule


class NetworkExposureModule(BaseSecurityModule):
    module_id = "M11"
    module_key = "network"
    module_name = "Network Exposure & Database Connectivity Testing"
    test_description = (
        "Assess wildcard interface bindings, internet/external reachability, unrestricted host ACLs, "
        "SQL Browser/TNS listener exposure, and network segmentation weaknesses."
    )

    def execute(self, ctx: AssessmentContext) -> ModuleExecutionResult:
        return self._run_timed(ctx, self._execute_impl)

    def _execute_impl(self, ctx: AssessmentContext) -> ModuleExecutionResult:
        ctx.safety_guard.check_active()
        engine = (ctx.snapshot.engine or ctx.target.database_type).lower()
        cfg = ctx.snapshot.configuration

        findings = []
        evidence_items = []
        passed = 0
        seq = 1

        # 1. Wildcard bind address
        passed += 1
        bind_val = str(
            cfg.get("bind_address")
            or cfg.get("listen_addresses")
            or (cfg.get("net", {}).get("bindIp") if isinstance(cfg.get("net"), dict) else "")
            or ""
        ).strip()
        if bind_val in ("0.0.0.0", "*", "::", "0.0.0.0,::"):
            f, ev = self._create_finding(
                ctx,
                seq_index=seq,
                check_id="NET-WILDCARD-BIND",
                title=f"Database Listener Bound to All Network Interfaces ({bind_val})",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                cwe="CWE-668",
                affected_component="Database Network Bind Configuration",
                description=f"Database daemon binds on `{bind_val}`, accepting connections on every host network interface.",
                impact="Violates network segmentation and exposes database ports across unintended interfaces.",
                evidence_text=f"listen/bind setting = '{bind_val}'",
                reproduction_steps=["Inspect server listen_addresses / bind_address / bindIp variable."],
                poc=f"bind={bind_val}",
                root_cause="Default or permissive wildcard listener binding.",
                remediation="Bind strictly to internal management/app subnet IP or localhost.",
            )
            findings.append(f)
            evidence_items.append(ev)
            seq += 1

        # 2. PostgreSQL pg_hba.conf broad network rules (0.0.0.0/0 or ::/0)
        hba_rules = cfg.get("pg_hba_rules", [])
        if hba_rules:
            passed += 1
            broad_hba = [r for r in hba_rules if str(r.get("address", "")) in ("0.0.0.0/0", "::/0", "all")]
            if broad_hba:
                f, ev = self._create_finding(
                    ctx,
                    seq_index=seq,
                    check_id="NET-PGHBA-UNRESTRICTED",
                    title="PostgreSQL pg_hba.conf Permits Unrestricted Source Networks (0.0.0.0/0)",
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
                    cwe="CWE-284",
                    affected_component="pg_hba.conf",
                    description=f"pg_hba.conf allows connections from unrestricted CIDR(s): {broad_hba}.",
                    impact="Any host able to reach TCP/5432 can attempt authentication or exploit pre-auth flaws.",
                    evidence_text=str(broad_hba),
                    reproduction_steps=["Inspect pg_hba.conf address column."],
                    poc=str(broad_hba[0]),
                    root_cause="Overly permissive pg_hba.conf CIDR mask.",
                    remediation="Restrict pg_hba.conf entries to explicit application server IP/CIDR subnets and require `hostssl`.",
                )
                findings.append(f)
                evidence_items.append(ev)
                seq += 1

        # 3. Oracle TNS listener restrictions
        if engine == "oracle":
            passed += 1
            if cfg.get("tns_unauth_command_exposed") or str(cfg.get("ADMIN_RESTRICTIONS_LISTENER", "")).upper() == "OFF":
                f, ev = self._create_finding(
                    ctx,
                    seq_index=seq,
                    check_id="NET-ORACLE-TNS-ADMIN",
                    title="Oracle TNS Listener Lacks Remote Administration Restrictions",
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L",
                    cwe="CWE-284",
                    affected_component="listener.ora / TNS Listener",
                    description="TNS listener responded to unauthenticated management/version commands or has ADMIN_RESTRICTIONS_LISTENER=OFF.",
                    impact="Attackers may probe listener state or attempt TNS poisoning/registration attacks.",
                    evidence_text=f"tns_unauth_command_exposed={cfg.get('tns_unauth_command_exposed')}, ADMIN_RESTRICTIONS_LISTENER={cfg.get('ADMIN_RESTRICTIONS_LISTENER')}",
                    reproduction_steps=["Send TNS COMMAND=version probe and inspect listener.ora."],
                    poc="Unauthenticated TNS command response",
                    root_cause="Missing listener ADMIN_RESTRICTIONS_LISTENER=ON and VALID_NODE_CHECKING_REGISTRATION.",
                    remediation="Set `ADMIN_RESTRICTIONS_LISTENER=ON` and enable VNCR/COST in listener.ora.",
                )
                findings.append(f)
                evidence_items.append(ev)
                seq += 1

        # 4. MSSQL SQL Browser exposure
        if engine == "mssql" and cfg.get("sql_browser_instances"):
            passed += 1
            f, ev = self._create_finding(
                ctx,
                seq_index=seq,
                check_id="NET-MSSQL-BROWSER",
                title="MSSQL SQL Server Browser Service (UDP 1434) Exposes Instance Metadata",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                cwe="CWE-200",
                affected_component="UDP/1434 SQL Server Browser",
                description=f"SQL Browser responded with instance enumeration: {cfg['sql_browser_instances']}.",
                impact="Allows unauthenticated attackers to discover named instances, dynamic TCP ports, and versions.",
                evidence_text=str(cfg["sql_browser_instances"]),
                reproduction_steps=[f"Send CLNT_UCAST_EX (0x02) UDP packet to {ctx.target.host}:1434."],
                poc="UDP 1434 instance response",
                root_cause="SQL Server Browser service exposed to untrusted network segments.",
                remediation="Configure static SQL Server ports, block UDP/1434 at firewall, and disable SQL Browser if unneeded.",
            )
            findings.append(f)
            evidence_items.append(ev)
            seq += 1

        # 5. Firewall & Cloud Security-Group config file inspection (AWS SG JSON / ufw / iptables rules)
        for cfg_path in ctx.target.config_files:
            from pathlib import Path

            p = Path(cfg_path)
            if p.exists() and p.is_file() and any(k in p.name.lower() for k in ("sg", "firewall", "security_group", "ufw", "iptables")):
                passed += 1
                text = p.read_text(encoding="utf-8", errors="replace")
                if ("0.0.0.0/0" in text or "::/0" in text) and any(
                    str(prt) in text for prt in (3306, 5432, 1433, 1521, 27017, 6379, 9200)
                ):
                    f, ev = self._create_finding(
                        ctx,
                        seq_index=seq,
                        check_id="NET-FIREWALL-ANY-INGRESS",
                        title=f"Firewall / Security Group Allows Unrestricted DB Ingress (0.0.0.0/0) in {p.name}",
                        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
                        cwe="CWE-284",
                        affected_component=str(p),
                        description=f"Firewall/SG evidence `{p.name}` allows `0.0.0.0/0` or `::/0` to database port(s).",
                        impact="Permits arbitrary network hosts to reach database services.",
                        evidence_text=text[:300],
                        reproduction_steps=[f"Inspect ingress CIDR rules in `{p}`."],
                        poc=f"0.0.0.0/0 ingress rule in {p.name}",
                        root_cause="Overly broad security-group/firewall ingress rule.",
                        remediation="Restrict firewall/SG ingress exclusively to approved application security groups or private CIDRs.",
                    )
                    findings.append(f)
                    evidence_items.append(ev)
                    seq += 1

        # 6. External reachability / Cloud public accessibility
        passed += 1
        exposure = classify_exposure(ctx.target.host) if ctx.target.host not in ("config-only", "cloud-metadata") else ExposureScope.INTERNAL
        if exposure == ExposureScope.EXTERNAL or ctx.target.cloud_metadata.get("publicly_accessible") is True:
            f, ev = self._create_finding(
                ctx,
                seq_index=seq,
                check_id="NET-EXTERNAL-EXPOSURE",
                title=f"Database Service ({engine.upper()}) Exposed Externally / Publicly Accessible",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
                cwe="CWE-284",
                affected_component=self._target_label(ctx),
                description=f"Target {self._target_label(ctx)} is classified as publicly/externally reachable.",
                impact="Direct internet exposure exposes database services to automated scanning, brute-force, and zero-day attacks.",
                evidence_text=f"host={ctx.target.host}, exposure={exposure.value}, cloud_public={ctx.target.cloud_metadata.get('publicly_accessible')}",
                reproduction_steps=["Verify target IP routability or cloud PubliclyAccessible setting."],
                poc=self._target_label(ctx),
                root_cause="Database deployed with public IP / security group ingress 0.0.0.0/0.",
                remediation="Move database to private VPC subnet and restrict ingress strictly to application/VPN security groups.",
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
            summary=f"Network exposure review completed ({passed} checks, {len(findings)} finding(s)).",
        )
