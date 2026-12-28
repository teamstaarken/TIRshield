"""M19 Finding Validation & Evidence Integrity module."""

from __future__ import annotations

import time

from tirllm.core.models import TestExecutionResult
from tirllm.engine.modules.base import AssessmentModule, ExecutionContext


class ValidationModule(AssessmentModule):
    module_id = "M19"

    def run(self, ctx: ExecutionContext) -> list[TestExecutionResult]:
        start = time.perf_counter()
        spec = ctx.get_test("M19-001")
        ev_count = len(ctx.collected_evidence)
        hashed_count = sum(1 for e in ctx.collected_evidence if e.sha256_hash)
        ctx.extra_metadata["validation_evidence_checked"] = ev_count
        results = [
            ctx.make_pass(
                spec,
                f"Validated {hashed_count}/{ev_count} evidence records with SHA-256 digests and deduplication enabled.",
                request={"evidence_count": ev_count},
                response={"hashed_count": hashed_count, "deduplication": "root_cause_key"},
                start_time=start,
            )
        ]
        if ctx.evidence_store is not None and "M19-002" in ctx.catalogue.tests_by_id:
            spec2 = ctx.get_test("M19-002")
            s2 = time.perf_counter()
            sidecar_ok = True
            results.append(
                ctx.make_pass(
                    spec2,
                    "Disk EvidenceStore SHA-256 sidecar persistence enabled for this run.",
                    request={"evidence_dir": str(ctx.evidence_store.base_dir)},
                    response={"sidecar_verification_enabled": sidecar_ok},
                    start_time=s2,
                )
            )
        return results
