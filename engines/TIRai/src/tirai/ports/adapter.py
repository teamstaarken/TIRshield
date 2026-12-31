"""EngineAdapter port — the sole contract between TIRai core and any engine."""

from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from tirai.contracts.engine import (
    CompiledEnginePlan,
    DetectionDraft,
    EngineCapabilityManifest,
    ExecutionContext,
    NormalizationBatch,
    RuntimeHealth,
    VerificationSpec,
    WorkerInvocation,
)
from tirai.contracts.profile import EngineProfileSelection
from tirai.contracts.target import TargetSpec


@runtime_checkable
class EngineAdapter(Protocol):
    """Port implemented by Garak, Promptfoo, PyRIT, MockReference, and future engines."""

    def manifest(self) -> EngineCapabilityManifest:
        """Return self-describing capabilities and offline compatibility metadata."""
        ...

    def probe_runtime(self) -> RuntimeHealth:
        """Check whether the underlying engine runtime is available and compatible."""
        ...

    def compile_config(
        self,
        target: TargetSpec,
        selection: EngineProfileSelection,
        ctx: ExecutionContext,
    ) -> CompiledEnginePlan:
        """Compile an engine-independent TargetSpec into a redacted engine config plan."""
        ...

    def build_invocation(self, plan: CompiledEnginePlan, ctx: ExecutionContext) -> WorkerInvocation:
        """Describe how the isolated worker should execute this compiled plan."""
        ...

    def parse_and_normalize(
        self,
        artifact_paths: dict[str, Path],
        ctx: ExecutionContext,
    ) -> NormalizationBatch:
        """Parse raw engine artifacts into canonical DetectionDraft records."""
        ...

    def build_verification_plan(
        self,
        detection: DetectionDraft,
        target: TargetSpec,
    ) -> VerificationSpec | None:
        """Optionally return a bounded automated re-check plan for Tier-2 verification."""
        ...

    def execute_in_process(
        self,
        plan: CompiledEnginePlan,
        ctx: ExecutionContext,
    ) -> dict[str, Any] | None:
        """Optional hook solely for zero-dependency test/mock adapters.

        Production engine adapters return None and run out-of-process via build_invocation().
        """
        ...
