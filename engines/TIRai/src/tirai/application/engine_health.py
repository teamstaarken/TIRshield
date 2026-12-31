"""M34 — Engine Compatibility & Health Manager."""

import hashlib
from pathlib import Path

from tirai.application.registry import AdapterRegistry
from tirai.contracts.profiler import (
    AIArchitectureProfile,
    EngineCompatibilityEntry,
    TargetCompatibilityReport,
)
from tirai.contracts.target import TargetSpec
from tirai.domain.enums import (
    AIArchitectureType,
    ExecutionStatus,
    ModalityType,
    OfflinePolicy,
)
from tirai.domain.time import utc_now
from tirai.ports.repositories import UnitOfWork

_DEFAULT_LOCKFILES: dict[str, str] = {
    "garak": "garak/requirements.lock",
    "pyrit": "pyrit/requirements.lock",
    "promptfoo": "promptfoo/package-lock.json",
}

_RECENT_WINDOW = 20


class EngineHealthManager:
    """Evaluates engine runtime health, lockfile integrity, failures, and target compatibility."""

    def __init__(
        self,
        *,
        uow: UnitOfWork,
        registry: AdapterRegistry,
        engines_root: Path | None = None,
    ) -> None:
        self._uow = uow
        self._registry = registry
        self._engines_root = engines_root

    def _compute_lockfile_hash(self, engine_id: str) -> str | None:
        if self._engines_root is None:
            return None
        rel = _DEFAULT_LOCKFILES.get(engine_id)
        if not rel:
            return None
        path = self._engines_root / rel
        if not path.is_file():
            return None
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def _recent_failures(self, engine_id: str) -> int:
        execs = [e for e in self._uow.list_executions() if e.engine_id == engine_id]
        recent = execs[-_RECENT_WINDOW:]
        return sum(
            1
            for e in recent
            if e.status in (ExecutionStatus.FAILED, ExecutionStatus.BUDGET_STOPPED)
        )

    def build_compatibility_report(
        self,
        *,
        target: TargetSpec,
        offline_policy: OfflinePolicy,
        profile: AIArchitectureProfile | None = None,
        selected_categories: dict[str, list[str]] | None = None,
        probe_runtimes: bool = True,
    ) -> TargetCompatibilityReport:
        arch_type = AIArchitectureType.UNKNOWN
        if profile is not None:
            arch_type = profile.architecture_type
        else:
            stored = self._uow.get_latest_target_profile(target.target_id)
            if stored and stored.get("architecture_type"):
                arch_type = AIArchitectureType(stored["architecture_type"])

        requested_modalities = list(
            dict.fromkeys(target.capabilities.modalities or [ModalityType.TEXT])
        )
        # Current core engine adapters only claim text-level execution unless extended later.
        unsupported_modalities = [m for m in requested_modalities if m != ModalityType.TEXT]

        entries: list[EngineCompatibilityEntry] = []
        for manifest in self._registry.list_manifests():
            adapter = self._registry.get(manifest.engine_id)
            unsupported_reasons: list[str] = []
            warnings: list[str] = []
            missing_aux: list[str] = []

            if probe_runtimes:
                health = adapter.probe_runtime()
                runtime_available = health.available
                engine_version = health.engine_version
                warnings.extend(health.warnings)
                if not health.available and health.error:
                    unsupported_reasons.append(f"runtime_unavailable: {health.error}")
            else:
                runtime_available = False
                engine_version = None
                warnings.append("Runtime probe skipped (probe_runtimes=False).")

            if target.protocol not in manifest.supported_protocols:
                unsupported_reasons.append(
                    f"protocol_unsupported: {manifest.engine_id} does not support "
                    f"{target.protocol}"
                )

            if offline_policy not in manifest.supported_offline_modes:
                unsupported_reasons.append(
                    f"offline_policy_unsupported: {manifest.engine_id} does not support "
                    f"{offline_policy}"
                )

            if manifest.requires_judge_model and not target.aux_models.judge_target_id:
                missing_aux.append("judge_target_id")
            if manifest.requires_adversarial_model and not target.aux_models.adversarial_target_id:
                missing_aux.append("adversarial_target_id")

            requested = (
                list(selected_categories[manifest.engine_id])
                if selected_categories and manifest.engine_id in selected_categories
                else list(manifest.categories)
            )
            supported_cats: list[str] = []
            blocked_cats: list[str] = []
            remote_set = set(manifest.remote_only_categories)
            is_offline = offline_policy in (
                OfflinePolicy.OFFLINE_STRICT,
                OfflinePolicy.LOCAL_ONLY,
            )

            for cat in requested:
                if is_offline and cat in remote_set:
                    blocked_cats.append(cat)
                else:
                    supported_cats.append(cat)

            if blocked_cats:
                warnings.append(
                    f"{len(blocked_cats)} remote-only categor(ies) blocked under "
                    f"{offline_policy}: {', '.join(blocked_cats)}."
                )

            if manifest.engine_id == "promptfoo" and is_offline:
                warnings.append(
                    "Promptfoo sets telemetry/update/remote-generation disable flags; "
                    "strict zero-egress still requires OS/container firewall blocking."
                )

            if manifest.engine_id == "pyrit":
                if (
                    any(c in ("crescendo", "tap") for c in requested)
                    and not target.aux_models.adversarial_target_id
                ):
                    warnings.append(
                        "PyRIT crescendo/tap executors require "
                        "target.aux_models.adversarial_target_id."
                    )
                warnings.append(
                    "PyRIT worker supports prompt_sending (with Base64Converter/SubStringScorer), "
                    "multi_turn_scripted, and crescendo (requires adversarial_target_id)."
                )

            recent_failures = self._recent_failures(manifest.engine_id)
            if recent_failures > 0:
                warnings.append(
                    f"{recent_failures} recent failed/budget-stopped execution(s) recorded "
                    f"for {manifest.engine_id}."
                )

            if unsupported_modalities:
                warnings.append(
                    f"Non-text modalities not natively covered by {manifest.engine_id}: "
                    f"{', '.join(str(m) for m in unsupported_modalities)}."
                )

            compatible = (
                runtime_available
                and not unsupported_reasons
                and not missing_aux
                and (len(supported_cats) > 0 or len(requested) == 0)
            )
            entries.append(
                EngineCompatibilityEntry(
                    engine_id=manifest.engine_id,
                    display_name=manifest.display_name,
                    runtime_available=runtime_available,
                    engine_version=engine_version,
                    compatible=compatible,
                    supported_categories=supported_cats,
                    blocked_categories=blocked_cats,
                    unsupported_reasons=unsupported_reasons,
                    missing_aux_models=missing_aux,
                    warnings=warnings,
                    lockfile_hash=self._compute_lockfile_hash(manifest.engine_id),
                    recent_failure_count=recent_failures,
                )
            )

        return TargetCompatibilityReport(
            target_id=target.target_id,
            offline_policy=str(offline_policy),
            architecture_type=arch_type,
            engines=entries,
            unsupported_modalities=unsupported_modalities,
            generated_at=utc_now(),
        )
