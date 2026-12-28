"""Mandatory Safety Control Engine (M14, Part D §7).

Enforces:
- Hard prohibited action blocklist (never unlock doors, extract video, download docs, spray passwords, exploit)
- Automatic OT/ICS/BMS/Medical strict passive-only guardrail
- Scope & exclusion override gate (exclusions always win)
- Maintenance-window & explicit approval gate for high-impact checks
- Per-host error circuit breaker
- Emergency kill-switch file detection
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from tirinfra.core.enums import (
    PROHIBITED_SAFETY_ACTIONS,
    DeviceCategory,
    ExecutionProfile,
    Severity,
    SkipReason,
)
from tirinfra.core.models import AssetRecord
from tirinfra.core.scope import ScopeValidationResult


@dataclass
class SafetyDecision:
    allowed: bool
    skip_reason: SkipReason | None = None
    reason: str = "Approved"


@dataclass
class SafetyController:
    scope_result: ScopeValidationResult | None
    profile: ExecutionProfile = ExecutionProfile.PASSIVE
    kill_switch_paths: list[Path] = field(default_factory=list)
    host_error_threshold: int = 3
    _host_errors: dict[str, int] = field(default_factory=dict)

    def kill_switch_active(self) -> bool:
        return any(p.exists() for p in self.kill_switch_paths)

    def record_host_error(self, ip: str) -> None:
        self._host_errors[ip] = self._host_errors.get(ip, 0) + 1

    def is_circuit_open(self, ip: str) -> bool:
        return self._host_errors.get(ip, 0) >= self.host_error_threshold

    def evaluate_action(self, action_name: str) -> SafetyDecision:
        if action_name.lower() in PROHIBITED_SAFETY_ACTIONS:
            return SafetyDecision(
                allowed=False,
                skip_reason=SkipReason.SAFETY_BLOCKED,
                reason=f"Action '{action_name}' is unconditionally prohibited by TIRinfra safety policy.",
            )
        return SafetyDecision(allowed=True)

    def evaluate_check(
        self,
        asset: AssetRecord,
        *,
        check_id: str,
        min_profile: ExecutionProfile = ExecutionProfile.PASSIVE,
        requires_auth: bool = False,
        requires_approval: bool = False,
        risk_level: Severity = Severity.LOW,
        active_network_probe: bool = False,
        passive_only_profile: bool = False,
        auth_available: bool = False,
    ) -> SafetyDecision:
        # 1. Kill-switch check
        if self.kill_switch_active():
            return SafetyDecision(False, SkipReason.SAFETY_BLOCKED, "Emergency kill-switch file detected.")

        # 2. Explicit exclusion ALWAYS overrides everything
        if asset.excluded or (self.scope_result and self.scope_result.is_excluded(asset.ip)):
            return SafetyDecision(False, SkipReason.EXCLUDED_BY_SCOPE, "Asset is on explicit exclusion list.")

        # 3. Circuit breaker
        if self.is_circuit_open(asset.ip):
            return SafetyDecision(False, SkipReason.CIRCUIT_BREAKER_OPEN, "Per-host error threshold reached.")

        # 4. OT / ICS / Medical / Biometric safety guardrails
        if (asset.ot_protected or asset.device_category == DeviceCategory.OT_ICS) and active_network_probe:
            return SafetyDecision(
                False,
                SkipReason.OT_PROTECTED,
                "OT/ICS/BMS/Medical asset auto-protected in strict passive-only mode.",
            )
        if passive_only_profile and active_network_probe:
            return SafetyDecision(
                False,
                SkipReason.SAFETY_BLOCKED,
                f"Device profile enforces passive-only safety for {asset.device_category.value}.",
            )

        # 5. Profile hierarchy enforcement
        order = {
            ExecutionProfile.PASSIVE: 0,
            ExecutionProfile.DISCOVERY: 1,
            ExecutionProfile.SAFE: 2,
            ExecutionProfile.AUTHENTICATED: 3,
            ExecutionProfile.CONTROLLED_VALIDATION: 4,
            ExecutionProfile.CUSTOM: 2,
        }
        if active_network_probe and self.profile == ExecutionProfile.PASSIVE:
            return SafetyDecision(False, SkipReason.PASSIVE_MODE, "Passive profile forbids active probing.")
        if order.get(self.profile, 0) < order.get(min_profile, 0):
            if self.profile == ExecutionProfile.CUSTOM and self.scope_result and self.scope_result.scope:
                if check_id not in self.scope_result.scope.custom_allowed_checks:
                    return SafetyDecision(
                        False,
                        SkipReason.UNSUPPORTED_PROFILE,
                        f"Check {check_id} not explicitly listed in custom_allowed_checks.",
                    )
            else:
                return SafetyDecision(
                    False,
                    SkipReason.PASSIVE_MODE if self.profile == ExecutionProfile.PASSIVE else SkipReason.UNSUPPORTED_PROFILE,
                    f"Profile '{self.profile.value}' is below required '{min_profile.value}'.",
                )

        # 6. RoE authorization checks for active/high-impact checks
        if active_network_probe:
            if not self.scope_result or not self.scope_result.valid:
                return SafetyDecision(False, SkipReason.AUTHORIZATION_MISSING, "Valid authorized scope required.")
            ok, skip_r, msg = self.scope_result.is_target_authorized(asset.ip)
            if not ok:
                return SafetyDecision(False, skip_r or SkipReason.EXCLUDED_BY_SCOPE, msg)

        if requires_auth and not auth_available:
            return SafetyDecision(False, SkipReason.AUTH_REQUIRED, "Approved read-only credentials not provided.")

        if requires_approval or risk_level in {Severity.HIGH, Severity.CRITICAL}:
            scope = self.scope_result.scope if self.scope_result else None
            approved_list = scope.approved_high_impact_checks if scope else []
            if check_id not in approved_list:
                return SafetyDecision(
                    False,
                    SkipReason.APPROVAL_REQUIRED,
                    f"Check {check_id} requires explicit approval in scope.approved_high_impact_checks.",
                )
            if scope and not scope.authorization.maintenance_window:
                return SafetyDecision(
                    False,
                    SkipReason.MAINTENANCE_WINDOW_REQUIRED,
                    "High-impact check requires authorization.maintenance_window=true.",
                )

        return SafetyDecision(True, None, "Approved")
