"""M1: Database Discovery & Asset Identification module."""

from __future__ import annotations

from dataclasses import asdict

from ..core.models import (
    AuthRequirementStatus,
    ExposureScope,
    ModuleExecutionResult,
    ServiceStatus,
    ValidationStatus,
)
from ..discovery.scanner import DEFAULT_DB_PORTS, DatabaseDiscoveryScanner
from .base import AssessmentContext, BaseSecurityModule


class DiscoveryModule(BaseSecurityModule):
    module_id = "M01"
    module_key = "discovery"
    module_name = "Database Discovery & Asset Identification"
    test_description = (
        "Identify database hosts, ports (standard & unexpected), engines, versions, "
        "exposure scope (Internal/External), and authentication requirements."
    )

    def execute(self, ctx: AssessmentContext) -> ModuleExecutionResult:
        return self._run_timed(ctx, self._execute_impl)

    def _execute_impl(self, ctx: AssessmentContext) -> ModuleExecutionResult:
        ctx.safety_guard.check_active()
        findings = []
        evidence_items = []
        discovered = list(ctx.discovered_assets)
        passed = 0
        skipped = 0
        skip_reasons: list[str] = []

        if not discovered:
            if ctx.target.sqlite_path:
                scanner = DatabaseDiscoveryScanner(
                    safety_guard=ctx.safety_guard, timeout=ctx.safety_options.connect_timeout_sec
                )
                discovered = scanner.discover([ctx.target.sqlite_path])
            elif ctx.target.host and ctx.target.host not in ("config-only", "cloud-metadata"):
                scanner = DatabaseDiscoveryScanner(
                    safety_guard=ctx.safety_guard, timeout=ctx.safety_options.connect_timeout_sec
                )
                port_spec = str(ctx.target.port) if ctx.target.port else None
                discovered = scanner.discover([ctx.target.host], port_spec=port_spec)
            else:
                skipped += 1
                skip_reasons.append(
                    "Active network port discovery skipped for metadata/config-only target (no live host IP provided)."
                )

        if discovered:
            passed += 1
            ev = self._write_evidence_file(
                ctx,
                evidence_id=f"EV-{ctx.engagement.engagement_id}-M01-INV",
                finding_id="",
                evidence_type="discovery_inventory",
                title="M01 Database Discovery Inventory",
                content=[a.model_dump() for a in discovered],
            )
            evidence_items.append(ev)

        seq = 1
        for asset in discovered:
            if asset.service_status != ServiceStatus.OPEN:
                continue

            # Check non-standard port usage
            expected_engine = DEFAULT_DB_PORTS.get(asset.port)
            if asset.port and expected_engine and expected_engine != asset.database_type and asset.database_type != "unknown":
                passed += 1
                f, ev = self._create_finding(
                    ctx,
                    seq_index=seq,
                    check_id="DISC-NONSTD-PORT",
                    title=f"Database Service ({asset.database_type}) Running on Unexpected Port {asset.port}",
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                    cwe="CWE-200",
                    affected_component=f"{asset.target_host}:{asset.port}",
                    description=(
                        f"Protocol identification confirmed {asset.database_type} (v{asset.version}) listening on "
                        f"non-standard port {asset.port} instead of its standard port."
                    ),
                    impact="Non-standard database ports obscure asset inventory and may bypass standard firewall rules or monitoring.",
                    evidence_text=f"Host={asset.target_host}, Port={asset.port}, Banner={asset.banner}",
                    reproduction_steps=[
                        f"Connect TCP to {asset.target_host}:{asset.port} and perform {asset.database_type} protocol handshake.",
                    ],
                    poc=f"tirdb discover --target {asset.target_host}:{asset.port}",
                    root_cause="Database daemon configured on non-standard port without inventory/firewall alignment.",
                    remediation="Standardize service ports behind firewall segmentation and maintain accurate asset inventory.",
                    validation_status=ValidationStatus.CONFIRMED,
                    evidence_payload=asset.model_dump(),
                )
                findings.append(f)
                evidence_items.append(ev)
                seq += 1

            # Check externally exposed or unauthenticated database service
            if asset.exposure == ExposureScope.EXTERNAL or asset.authentication == AuthRequirementStatus.NOT_REQUIRED:
                passed += 1
                is_unauth = asset.authentication == AuthRequirementStatus.NOT_REQUIRED
                vector = (
                    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
                    if is_unauth
                    else "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
                )
                f, ev = self._create_finding(
                    ctx,
                    seq_index=seq,
                    check_id="DISC-EXPOSED-SVC",
                    title=(
                        f"Unauthenticated {asset.database_type} Service Exposed on {asset.target_host}:{asset.port}"
                        if is_unauth
                        else f"Externally Reachable {asset.database_type} Database Service on {asset.target_host}:{asset.port}"
                    ),
                    cvss_vector=vector,
                    cwe="CWE-284" if is_unauth else "CWE-668",
                    affected_component=f"{asset.target_host}:{asset.port}",
                    description=(
                        f"Discovery detected {asset.database_type} ({asset.version}) with exposure={asset.exposure.value} "
                        f"and authentication={asset.authentication.value}."
                    ),
                    impact="Unauthorized network callers can enumerate database metadata or directly access stored data.",
                    evidence_text=f"Banner={asset.banner} | Exposure={asset.exposure.value} | Auth={asset.authentication.value}",
                    reproduction_steps=[
                        f"Run `tirdb discover --target {asset.target_host}:{asset.port}`.",
                        "Observe protocol handshake and authentication requirement response.",
                    ],
                    poc=f"tirdb discover --target {asset.target_host}:{asset.port}",
                    root_cause="Database listener bound to exposed interface or lacking mandatory authentication.",
                    remediation="Enforce strict network ACLs/private subnet isolation and mandatory strong authentication.",
                    validation_status=ValidationStatus.CONFIRMED,
                    evidence_payload=asset.model_dump(),
                )
                findings.append(f)
                evidence_items.append(ev)
                seq += 1

        # Evaluate per-database Protocol Validation Engine profile (handshake, capabilities, error analysis, fingerprint)
        proto = ctx.snapshot.protocol_profile
        if proto is not None:
            passed += 1
            ev_proto = self._write_evidence_file(
                ctx,
                evidence_id=f"EV-{ctx.engagement.engagement_id}-M01-PROTO",
                finding_id="",
                evidence_type="protocol_validation_profile",
                title=f"M01 {proto.engine.upper()} Protocol-Native Validation Profile",
                content=asdict(proto),
            )
            evidence_items.append(ev_proto)
            if proto.insecure_protocol_flags:
                f, ev = self._create_finding(
                    ctx,
                    seq_index=seq,
                    check_id="PROTO-INSECURE-CONFIG",
                    title=f"{proto.engine.upper()} Protocol-Native Inspection Detected Weak Protocol Characteristics",
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
                    cwe="CWE-200",
                    affected_component=f"{ctx.target.host}:{ctx.target.port or ctx.snapshot.port} ({proto.protocol_version})",
                    description=(
                        f"Engine-specific protocol validation ({proto.engine}) flagged protocol-level characteristics: "
                        + "; ".join(proto.insecure_protocol_flags)
                    ),
                    impact="Pre-authentication protocol negotiation leaks server internals or accepts downgrade/cleartext authentication.",
                    evidence_text=(
                        f"Protocol: {proto.protocol_version} | Capabilities: {proto.server_capabilities} | "
                        f"AuthMechanisms: {proto.advertised_auth_mechanisms} | Fingerprint: {proto.response_fingerprint} | "
                        f"RTTms: {proto.handshake_rtt_ms}"
                    ),
                    reproduction_steps=[f"Run protocol-native handshake validation against {self._target_label(ctx)}."],
                    poc="; ".join(proto.insecure_protocol_flags[:3]),
                    root_cause="Permissive pre-auth wire protocol capabilities or verbose error/banner negotiation.",
                    remediation="Enforce mandatory TLS negotiation, strip legacy auth plugins, and restrict pre-auth metadata.",
                    validation_status=ValidationStatus.CONFIRMED,
                    confidence_score=0.92,
                    evidence_payload=asdict(proto),
                )
                findings.append(f)
                evidence_items.append(ev)
                seq += 1

        return ModuleExecutionResult(
            module_id=self.module_id,
            module_name=self.module_name,
            target=self._target_label(ctx),
            test_description=self.test_description,
            status="Completed" if passed or not skipped else "Skipped",
            tests_passed=max(passed, 1 if discovered else 0),
            tests_skipped=skipped,
            skip_reasons=skip_reasons,
            findings=findings,
            evidence_items=evidence_items,
            discovery_assets=discovered,
            summary=f"Identified {len(discovered)} database service(s); raised {len(findings)} discovery exposure finding(s).",
        )
