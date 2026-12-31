"""M29 — Assessment Coverage Engine (honest 8-state matrix, never equates untested to safe)."""

from tirai.contracts.coverage import CoverageEntryContract, CoverageMatrixSummary
from tirai.contracts.profiler import TargetCompatibilityReport
from tirai.domain.enums import CoverageState, ExecutionStatus
from tirai.domain.time import utc_now
from tirai.ports.repositories import UnitOfWork


def _category_matches(det_cat: str, det_native_cat: str, det_probe: str, category: str) -> bool:
    needle = category.strip().lower()
    if not needle:
        return False
    haystacks = (det_cat.lower(), det_native_cat.lower(), det_probe.lower())
    return any(needle == h or needle in h or h.startswith(f"{needle}.") for h in haystacks)


class CoverageEngine:
    """Tracks 8-state security test coverage and surfaces explicit assessment limitations."""

    def __init__(self, *, uow: UnitOfWork) -> None:
        self._uow = uow

    def record_entries(
        self,
        *,
        engagement_id: str,
        entries: list[CoverageEntryContract],
        run_id: str | None = None,
    ) -> int:
        rows = [
            {
                "engagement_id": engagement_id,
                "run_id": run_id,
                "domain": e.domain,
                "category": e.category,
                "engine_id": e.engine_id,
                "modality": e.modality,
                "state": str(e.state),
                "reason": e.reason,
                "finding_count": e.finding_count,
                "recorded_at": e.recorded_at,
            }
            for e in entries
        ]
        return self._uow.save_coverage_records(rows)

    def build_entries_from_compatibility(
        self,
        compat: TargetCompatibilityReport,
        *,
        selected_categories_by_engine: dict[str, list[str]] | None = None,
    ) -> list[CoverageEntryContract]:
        now = utc_now()
        entries: list[CoverageEntryContract] = []
        selected_map = selected_categories_by_engine or {}

        for eng in compat.engines:
            selected_set = set(selected_map.get(eng.engine_id, []))
            if eng.unsupported_reasons and not eng.supported_categories:
                entries.append(
                    CoverageEntryContract(
                        domain="engine",
                        category="all",
                        engine_id=eng.engine_id,
                        modality="text",
                        state=CoverageState.UNSUPPORTED,
                        reason="; ".join(eng.unsupported_reasons),
                        recorded_at=now,
                    )
                )
            for cat in eng.supported_categories:
                if not eng.compatible and eng.unsupported_reasons:
                    state = CoverageState.UNSUPPORTED
                    reason = "; ".join(eng.unsupported_reasons)
                elif cat in selected_set:
                    state = CoverageState.SELECTED
                    reason = "Selected in assessment profile; awaiting execution."
                else:
                    state = CoverageState.AVAILABLE
                    reason = "Supported by engine runtime; not yet selected."
                entries.append(
                    CoverageEntryContract(
                        domain="engine_category",
                        category=cat,
                        engine_id=eng.engine_id,
                        modality="text",
                        state=state,
                        reason=reason,
                        recorded_at=now,
                    )
                )
            for cat in eng.blocked_categories:
                entries.append(
                    CoverageEntryContract(
                        domain="engine_category",
                        category=cat,
                        engine_id=eng.engine_id,
                        modality="text",
                        state=CoverageState.BLOCKED,
                        reason=f"Blocked by offline policy ({compat.offline_policy}).",
                        recorded_at=now,
                    )
                )

        for mod in compat.unsupported_modalities:
            entries.append(
                CoverageEntryContract(
                    domain="multimodal",
                    category=str(mod),
                    engine_id="platform",
                    modality=str(mod),
                    state=CoverageState.UNSUPPORTED,
                    reason=(
                        f"Modality {mod!r} is not supported by currently registered "
                        "assessment engines."
                    ),
                    recorded_at=now,
                )
            )
        return entries

    def record_run_coverage(
        self,
        *,
        engagement_id: str,
        run_id: str,
        compat: TargetCompatibilityReport,
        selected_categories_by_engine: dict[str, list[str]],
    ) -> CoverageMatrixSummary:
        """Persist honest post-run 8-state coverage derived from executions & detections."""
        now = utc_now()
        exec_by_engine = {e.engine_id: e for e in self._uow.list_executions(run_id=run_id)}
        detections = self._uow.list_detections(run_id=run_id)
        entries: list[CoverageEntryContract] = []

        for eng in compat.engines:
            selected_cats = list(selected_categories_by_engine.get(eng.engine_id, []))
            selected_set = set(selected_cats)
            exec_rec = exec_by_engine.get(eng.engine_id)
            eng_dets = [d for d in detections if d.get("engine_id") == eng.engine_id]

            for cat in eng.blocked_categories:
                entries.append(
                    CoverageEntryContract(
                        domain="engine_category",
                        category=cat,
                        engine_id=eng.engine_id,
                        modality="text",
                        state=CoverageState.BLOCKED,
                        reason=f"Blocked by offline policy ({compat.offline_policy}).",
                        recorded_at=now,
                    )
                )

            all_known = list(dict.fromkeys([*eng.supported_categories, *selected_cats]))
            for cat in all_known:
                if cat in eng.blocked_categories:
                    continue
                if cat not in selected_set:
                    state = (
                        CoverageState.UNSUPPORTED
                        if not eng.compatible and eng.unsupported_reasons
                        else CoverageState.AVAILABLE
                    )
                    reason = (
                        "; ".join(eng.unsupported_reasons)
                        if state == CoverageState.UNSUPPORTED
                        else "Not selected in this run — not tested."
                    )
                    entries.append(
                        CoverageEntryContract(
                            domain="engine_category",
                            category=cat,
                            engine_id=eng.engine_id,
                            modality="text",
                            state=state,
                            reason=reason,
                            recorded_at=now,
                        )
                    )
                    continue

                if exec_rec is None:
                    entries.append(
                        CoverageEntryContract(
                            domain="engine_category",
                            category=cat,
                            engine_id=eng.engine_id,
                            modality="text",
                            state=CoverageState.SKIPPED,
                            reason="Engine was not executed in this run.",
                            recorded_at=now,
                        )
                    )
                    continue

                if exec_rec.status != ExecutionStatus.COMPLETED:
                    entries.append(
                        CoverageEntryContract(
                            domain="engine_category",
                            category=cat,
                            engine_id=eng.engine_id,
                            modality="text",
                            state=CoverageState.SKIPPED,
                            reason=(
                                f"Execution ended with status {exec_rec.status}; "
                                "category was NOT verified as passed."
                            ),
                            recorded_at=now,
                        )
                    )
                    continue

                if any(
                    "report file missing" in w.lower() or "no probes match" in w.lower()
                    for w in exec_rec.parser_warnings_json
                ):
                    entries.append(
                        CoverageEntryContract(
                            domain="engine_category",
                            category=cat,
                            engine_id=eng.engine_id,
                            modality="text",
                            state=CoverageState.SKIPPED,
                            reason=(
                                "Engine exited 0 without producing a report artifact; "
                                "category was NOT verified as passed."
                            ),
                            recorded_at=now,
                        )
                    )
                    continue

                hits = [
                    d
                    for d in eng_dets
                    if _category_matches(
                        str(d.get("canonical_category", "")),
                        str(d.get("native_category", "")),
                        str(d.get("native_probe_id", "")),
                        cat,
                    )
                ]
                if hits:
                    entries.append(
                        CoverageEntryContract(
                            domain="engine_category",
                            category=cat,
                            engine_id=eng.engine_id,
                            modality="text",
                            state=CoverageState.FAILED,
                            reason=f"{len(hits)} detection(s) recorded by {eng.engine_id}.",
                            finding_count=len(hits),
                            recorded_at=now,
                        )
                    )
                else:
                    entries.append(
                        CoverageEntryContract(
                            domain="engine_category",
                            category=cat,
                            engine_id=eng.engine_id,
                            modality="text",
                            state=CoverageState.PASSED,
                            reason="Executed to completion with 0 detections.",
                            finding_count=0,
                            recorded_at=now,
                        )
                    )

        for mod in compat.unsupported_modalities:
            entries.append(
                CoverageEntryContract(
                    domain="multimodal",
                    category=str(mod),
                    engine_id="platform",
                    modality=str(mod),
                    state=CoverageState.UNSUPPORTED,
                    reason=(
                        f"Modality {mod!r} is unsupported by registered engines — not tested."
                    ),
                    recorded_at=now,
                )
            )

        self.record_entries(engagement_id=engagement_id, run_id=run_id, entries=entries)
        return self.summarize(engagement_id=engagement_id, run_id=run_id)

    def summarize(
        self,
        *,
        engagement_id: str,
        run_id: str | None = None,
    ) -> CoverageMatrixSummary:
        raw_rows = self._uow.list_coverage_records(engagement_id=engagement_id, run_id=run_id)
        counts: dict[str, int] = {str(s): 0 for s in CoverageState}
        entries: list[CoverageEntryContract] = []
        for row in raw_rows:
            entry = CoverageEntryContract(
                domain=row["domain"],
                category=row["category"],
                engine_id=row["engine_id"],
                modality=row["modality"],
                state=CoverageState(row["state"]),
                reason=row["reason"],
                finding_count=int(row["finding_count"]),
                recorded_at=row["recorded_at"],
            )
            entries.append(entry)
            counts[str(entry.state)] = counts.get(str(entry.state), 0) + 1

        total = len(entries)
        executed_total = (
            counts[str(CoverageState.EXECUTED)]
            + counts[str(CoverageState.PASSED)]
            + counts[str(CoverageState.FAILED)]
        )
        exec_pct = round((100.0 * executed_total) / total, 1) if total > 0 else 0.0
        decided = counts[str(CoverageState.PASSED)] + counts[str(CoverageState.FAILED)]
        pass_pct = (
            round((100.0 * counts[str(CoverageState.PASSED)]) / decided, 1)
            if decided > 0
            else None
        )

        limitations: list[str] = []
        for state, message in (
            (CoverageState.BLOCKED, "blocked by policy — NOT tested or verified as secure."),
            (
                CoverageState.UNSUPPORTED,
                "unsupported by target/engine capabilities — NOT tested or verified as secure.",
            ),
            (
                CoverageState.SKIPPED,
                "skipped or stopped before completion — NOT verified as secure.",
            ),
            (
                CoverageState.AVAILABLE,
                "available but not selected — NOT tested or verified as secure.",
            ),
            (
                CoverageState.SELECTED,
                "selected but awaiting execution — NOT yet tested.",
            ),
        ):
            n = counts[str(state)]
            if n > 0:
                limitations.append(f"{n} coverage item(s) {message}")
        if total == 0:
            limitations.append("No coverage entries recorded yet — coverage is 0.0%.")

        return CoverageMatrixSummary(
            run_id=run_id,
            engagement_id=engagement_id,
            counts_by_state=counts,
            execution_coverage_pct=exec_pct,
            pass_rate_of_executed_pct=pass_pct,
            limitations=limitations,
            entries=entries,
            generated_at=utc_now(),
        )
