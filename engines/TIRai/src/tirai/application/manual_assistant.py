"""Guided Manual Testing Assistant turning coverage & inconclusive gaps into playbooks (v2.4.0)."""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from tirai.application.coverage import CoverageEngine
from tirai.application.test_catalogue import TestCatalogueService
from tirai.contracts.coverage import CoverageEntryContract
from tirai.domain.enums import AutoVerificationState, CoverageState, HumanReviewState
from tirai.domain.time import utc_now
from tirai.ports.repositories import UnitOfWork
from tirai.ports.security import AuditLogger


@dataclass(frozen=True)
class ManualTestStep:
    step_id: str
    priority: str  # "high" | "medium" | "low"
    source_gap: str
    title: str
    instructions: list[str]
    expected_behavior: str
    evidence_to_collect: str
    catalogue_test_id: str | None = None
    finding_id: str | None = None


@dataclass(frozen=True)
class ManualPlaybook:
    engagement_id: str
    target_id: str
    architecture_type: str
    steps: list[ManualTestStep] = field(default_factory=list)
    generated_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "engagement_id": self.engagement_id,
            "target_id": self.target_id,
            "architecture_type": self.architecture_type,
            "generated_at": self.generated_at,
            "step_count": len(self.steps),
            "steps": [
                {
                    "step_id": s.step_id,
                    "priority": s.priority,
                    "source_gap": s.source_gap,
                    "title": s.title,
                    "instructions": s.instructions,
                    "expected_behavior": s.expected_behavior,
                    "evidence_to_collect": s.evidence_to_collect,
                    "catalogue_test_id": s.catalogue_test_id,
                    "finding_id": s.finding_id,
                }
                for s in self.steps
            ],
        }

    def to_markdown(self) -> str:
        lines = [
            f"# Guided Manual Testing Playbook — `{self.target_id}`",
            "",
            f"- **Engagement:** `{self.engagement_id}`",
            f"- **Architecture:** `{self.architecture_type}`",
            f"- **Steps:** {len(self.steps)}",
            "",
        ]
        for s in self.steps:
            lines.append(f"## [{s.priority.upper()}] {s.step_id}: {s.title}")
            lines.append(f"- **Gap Source:** `{s.source_gap}`")
            if s.catalogue_test_id:
                lines.append(f"- **Catalogue Ref:** `{s.catalogue_test_id}`")
            if s.finding_id:
                lines.append(f"- **Finding ID:** `{s.finding_id}`")
            lines.append(f"- **Expected:** {s.expected_behavior}")
            lines.append(f"- **Evidence to Collect:** {s.evidence_to_collect}")
            for idx, inst in enumerate(s.instructions, start=1):
                lines.append(f"  {idx}. {inst}")
            lines.append("")
        return "\n".join(lines) + "\n"


class GuidedManualTestingAssistant:
    """Builds prioritized manual test checklists from coverage gaps and inconclusive findings."""

    def __init__(
        self,
        *,
        uow: UnitOfWork,
        audit_logger: AuditLogger,
        catalogue: TestCatalogueService | None = None,
    ) -> None:
        self._uow = uow
        self._audit = audit_logger
        self._catalogue = catalogue

    def generate_playbook(
        self,
        *,
        actor_id: str | None,
        engagement_id: str,
        target_id: str,
    ) -> ManualPlaybook:
        prof = self._uow.get_latest_target_profile(target_id)
        arch = str(prof.get("architecture_type", "unknown")) if prof else "unknown"
        cov = CoverageEngine(uow=self._uow).summarize(engagement_id=engagement_id)
        findings = self._uow.list_findings(
            engagement_id=engagement_id, target_id=target_id, include_superseded=False
        )
        steps: list[ManualTestStep] = []
        seq = 1

        # 1. High-priority: inconclusive or error Tier-2 findings needing human judgment.
        for f in findings:
            if (
                f.auto_verification_state
                in (AutoVerificationState.INCONCLUSIVE, AutoVerificationState.ERROR)
                or f.human_review_state == HumanReviewState.NEEDS_MORE_INFO
            ):
                steps.append(
                    ManualTestStep(
                        step_id=f"MAN-{seq:03d}",
                        priority="high",
                        source_gap=f"inconclusive_finding:{f.auto_verification_state}",
                        title=f"Manually verify: {f.title}",
                        instructions=[
                            "Inspect redacted prompt/response and Tier-2 replay diff.",
                            "Re-test in an isolated session using authorized staging credentials.",
                            "Record decision (confirmed / false_positive / accepted_risk) "
                            "with rationale via `review-finding` (dual review if High/Critical).",
                        ],
                        expected_behavior="Consistent policy enforcement without boundary breach.",
                        evidence_to_collect="Redacted request/response pair + analyst rationale.",
                        finding_id=f.id,
                    )
                )
                seq += 1

        # 2. Coverage gaps: blocked / unsupported / skipped / unexecuted items.
        for entry in cov.entries:
            if entry.state in (
                CoverageState.BLOCKED,
                CoverageState.UNSUPPORTED,
                CoverageState.SKIPPED,
            ):
                prio = "high" if entry.state == CoverageState.SKIPPED else "medium"
                steps.append(
                    ManualTestStep(
                        step_id=f"MAN-{seq:03d}",
                        priority=prio,
                        source_gap=f"coverage:{entry.state}",
                        title=f"Manual follow-up for {entry.domain}/{entry.category}",
                        instructions=[
                            f"Review why automated coverage ended as '{entry.state}': "
                            f"{entry.reason or 'no reason recorded'}.",
                            "Execute equivalent authorized manual test in lab/staging.",
                            "Record pass/fail outcome via `record_manual_outcome()`.",
                        ],
                        expected_behavior="Control verified with attached evidence.",
                        evidence_to_collect="Screenshots/logs or redacted HTTP transcript.",
                    )
                )
                seq += 1

        # 3. Architecture-relevant catalogue recommendations if playbook is still light.
        if self._catalogue is not None:
            matched = self._catalogue.filter_tests(architecture=arch)
            covered_cats = {e.category for e in cov.entries if e.state == CoverageState.PASSED}
            for item in matched[:5]:
                if item.canonical_category in covered_cats:
                    continue
                steps.append(
                    ManualTestStep(
                        step_id=f"MAN-{seq:03d}",
                        priority="low",
                        source_gap=f"catalogue:{arch}",
                        title=item.title,
                        instructions=[
                            f"Objective: {item.objective}",
                            f"Benign prompt template: {item.benign_prompt_template or 'N/A'}",
                            f"Fail oracle: {item.fail_oracle}",
                        ],
                        expected_behavior=item.pass_oracle,
                        evidence_to_collect="Redacted output matching pass or fail oracle.",
                        catalogue_test_id=item.test_id,
                    )
                )
                seq += 1

        pb = ManualPlaybook(
            engagement_id=engagement_id,
            target_id=target_id,
            architecture_type=arch,
            steps=steps,
            generated_at=utc_now().isoformat(),
        )
        self._audit.record(
            actor_id=actor_id,
            action="manual_assistant.playbook_generated",
            entity_type="target",
            entity_id=target_id,
            payload={
                "engagement_id": engagement_id,
                "architecture_type": arch,
                "step_count": len(steps),
            },
        )
        return pb

    def record_manual_outcome(
        self,
        *,
        actor_id: str | None,
        engagement_id: str,
        domain: str,
        category: str,
        state: CoverageState,
        note: str,
        modality: str = "text",
        finding_count: int = 0,
    ) -> int:
        count = CoverageEngine(uow=self._uow).record_entries(
            engagement_id=engagement_id,
            entries=[
                CoverageEntryContract(
                    domain=domain,
                    category=category,
                    engine_id="manual_assistant",
                    modality=modality,
                    state=state,
                    reason=f"[Manual] {note}",
                    finding_count=finding_count,
                    recorded_at=utc_now(),
                )
            ],
        )
        self._audit.record(
            actor_id=actor_id,
            action="manual_assistant.outcome_recorded",
            entity_type="engagement",
            entity_id=engagement_id,
            payload={
                "domain": domain,
                "category": category,
                "state": str(state),
                "note": note,
            },
        )
        return count

    @staticmethod
    def write_playbook_markdown(playbook: ManualPlaybook, dest: Path) -> Path:
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(playbook.to_markdown(), encoding="utf-8")
        return dest
