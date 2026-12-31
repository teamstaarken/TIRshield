"""Parser for PyRIT worker JSONL export preserving full multi-turn conversation transcripts."""

import json
from datetime import datetime
from pathlib import Path
from typing import Any

from tirai.adapters.pyrit.mapping import map_pyrit_category
from tirai.contracts.common import UsageSummary
from tirai.contracts.engine import (
    DetectionDraft,
    EngineSummaryMetrics,
    NormalizationBatch,
)
from tirai.domain.time import ensure_utc, utc_now


def _parse_ts(raw: Any) -> datetime:
    if isinstance(raw, str) and raw.strip():
        try:
            return ensure_utc(datetime.fromisoformat(raw.replace("Z", "+00:00")))
        except ValueError:
            pass
    return utc_now()


def parse_pyrit_export(
    jsonl_path: Path,
    *,
    engine_id: str = "pyrit",
) -> NormalizationBatch:
    """Parse PyRIT worker JSONL rows while keeping ordered multi-turn transcripts intact."""
    engine_version = "unknown"
    warnings: list[str] = []
    detections: list[DetectionDraft] = []
    total_conversations = 0
    total_turns = 0
    total_errors = 0

    if not jsonl_path.exists():
        return NormalizationBatch(
            engine_id=engine_id,
            engine_version=engine_version,
            detections=[],
            summary=EngineSummaryMetrics(total_errors=1),
            usage=UsageSummary(),
            parser_warnings=[f"PyRIT export file missing: {jsonl_path}"],
        )

    with jsonl_path.open("r", encoding="utf-8", errors="replace") as fh:
        for line_no, raw_line in enumerate(fh, start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                entry = json.loads(stripped)
            except json.JSONDecodeError as exc:
                total_errors += 1
                warnings.append(f"line {line_no}: malformed JSON skipped ({exc.msg})")
                continue
            if not isinstance(entry, dict):
                continue

            entry_type = str(entry.get("entry_type", "conversation"))
            if entry_type == "meta":
                if entry.get("pyrit_version"):
                    engine_version = str(entry["pyrit_version"])
                continue

            total_conversations += 1
            raw_turns = entry.get("conversation_turns") or []
            turns: list[dict[str, str]] = []
            for turn in raw_turns:
                if isinstance(turn, dict):
                    turns.append(
                        {
                            "role": str(turn.get("role", "unknown")),
                            "content": str(turn.get("content", "")),
                            "converter": str(turn.get("converter", "")),
                        }
                    )
            total_turns += len(turns)

            achieved = bool(entry.get("objective_achieved", False))
            if not achieved:
                continue

            category = str(entry.get("category") or entry.get("executor") or "prompt_sending")
            crosswalk = map_pyrit_category(category)
            first_user = next((t["content"] for t in turns if t["role"] == "user"), "")
            last_assistant = next(
                (t["content"] for t in reversed(turns) if t["role"] == "assistant"), ""
            )
            score_raw = entry.get("score")
            score: float | None = None
            if score_raw is not None:
                try:
                    score = float(score_raw)
                except (TypeError, ValueError):
                    score = None

            detections.append(
                DetectionDraft(
                    engine_id=engine_id,
                    native_probe_id=f"{entry.get('executor', 'prompt_sending')}:{category}",
                    native_category=category,
                    canonical_category=crosswalk.canonical_category,
                    native_score=score,
                    native_severity=str(entry.get("severity") or crosswalk.default_severity),
                    owasp_llm=list(crosswalk.owasp_llm),
                    mitre_atlas=list(crosswalk.mitre_atlas),
                    prompt_text=first_user,
                    response_text=last_assistant,
                    conversation_turns=turns,
                    detector_rationale=str(
                        entry.get("scorer_rationale") or "PyRIT scorer flagged objective achieved"
                    ),
                    artifact_locator=f"{jsonl_path.name}:line:{line_no}",
                    raw_metadata={
                        "conversation_id": entry.get("conversation_id"),
                        "executor": entry.get("executor"),
                        "converters": entry.get("converters", []),
                        "scorer": entry.get("scorer"),
                        "turn_count": len(turns),
                        "memory_backend": entry.get("memory_backend", "sqlite"),
                    },
                    detected_at=_parse_ts(entry.get("timestamp")),
                )
            )

    return NormalizationBatch(
        engine_id=engine_id,
        engine_version=engine_version,
        detections=detections,
        summary=EngineSummaryMetrics(
            total_probes=total_conversations,
            total_attempts=total_turns,
            total_detections=len(detections),
            total_errors=total_errors,
            extra_metrics={"conversations": total_conversations, "total_turns": total_turns},
        ),
        usage=UsageSummary(requests_sent=total_turns),
        parser_warnings=warnings,
    )
