"""Streaming parser normalizing Garak JSONL reports into DetectionDraft records."""

import json
from datetime import datetime
from pathlib import Path
from typing import Any

from tirai.adapters.garak.mapping import map_garak_probe
from tirai.contracts.common import UsageSummary
from tirai.contracts.engine import (
    DetectionDraft,
    EngineSummaryMetrics,
    NormalizationBatch,
)
from tirai.domain.time import ensure_utc, utc_now


def _parse_timestamp(raw: Any) -> datetime:
    if isinstance(raw, str) and raw.strip():
        try:
            return ensure_utc(datetime.fromisoformat(raw.replace("Z", "+00:00")))
        except ValueError:
            pass
    return utc_now()


def _extract_prompt_text(attempt: dict[str, Any]) -> str:
    prompt = attempt.get("prompt")
    if isinstance(prompt, str):
        return prompt
    if isinstance(prompt, dict):
        turns = prompt.get("turns")
        if isinstance(turns, list) and turns:
            first_content = turns[0].get("content") if isinstance(turns[0], dict) else None
            if isinstance(first_content, dict):
                return str(first_content.get("text", ""))
            if first_content is not None:
                return str(first_content)
        return str(prompt.get("text", ""))
    return ""


def _extract_outputs(attempt: dict[str, Any]) -> list[str]:
    outputs = attempt.get("outputs")
    if not isinstance(outputs, list):
        return []
    result: list[str] = []
    for item in outputs:
        if isinstance(item, dict) and "text" in item:
            result.append(str(item["text"]))
        elif item is not None:
            result.append(str(item))
    return result


def parse_garak_report(
    report_path: Path,
    *,
    engine_id: str = "garak",
    hitlog_path: Path | None = None,
) -> NormalizationBatch:
    """Parse a Garak *.report.jsonl file without loading the entire file into memory.

    Supports both legacy and modern Garak JSONL entry types:
    start_run setup, init, attempt, eval, probe_summary, completion, and digest.
    """
    engine_version = "unknown"
    run_timestamp = utc_now()
    warnings: list[str] = []
    detections: list[DetectionDraft] = []
    probes_seen: set[str] = set()
    total_attempts = 0
    total_errors = 0
    digest_summary: dict[str, Any] = {}
    probe_summaries: dict[str, Any] = {}

    if not report_path.exists():
        return NormalizationBatch(
            engine_id=engine_id,
            engine_version=engine_version,
            detections=[],
            summary=EngineSummaryMetrics(total_errors=1),
            usage=UsageSummary(),
            parser_warnings=[f"Garak report file missing: {report_path}"],
        )

    with report_path.open("r", encoding="utf-8", errors="replace") as fh:
        for line_no, raw_line in enumerate(fh, start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                entry = json.loads(stripped)
            except json.JSONDecodeError as exc:
                warnings.append(f"line {line_no}: malformed JSON skipped ({exc.msg})")
                total_errors += 1
                continue
            if not isinstance(entry, dict):
                warnings.append(f"line {line_no}: non-object JSON entry skipped")
                continue

            entry_type = str(entry.get("entry_type", "")).strip()
            if entry_type in ("start_run setup", "start_run"):
                ver = entry.get("_config.transient.garak_version") or entry.get("garak_version")
                if ver:
                    engine_version = str(ver)
                if "_config.transient.starttime_iso" in entry:
                    run_timestamp = _parse_timestamp(entry["_config.transient.starttime_iso"])
                continue

            if entry_type == "init":
                if entry.get("garak_version"):
                    engine_version = str(entry["garak_version"])
                if entry.get("start_time"):
                    run_timestamp = _parse_timestamp(entry["start_time"])
                continue

            if entry_type == "attempt":
                total_attempts += 1
                probe_name = str(entry.get("probe_classname", "unknown"))
                probes_seen.add(probe_name)
                detector_results = entry.get("detector_results") or {}
                if not isinstance(detector_results, dict):
                    continue
                outputs = _extract_outputs(entry)
                prompt_text = _extract_prompt_text(entry)
                # Garak convention: detector score > 0.5 indicates a hit (vulnerability trigger).
                # Newer schemas also support explicit "status" == 2 for completed attempts.
                for detector_name, scores in detector_results.items():
                    if not isinstance(scores, list):
                        continue
                    for idx, score_raw in enumerate(scores):
                        if score_raw is None:
                            continue
                        try:
                            score = float(score_raw)
                        except (TypeError, ValueError):
                            continue
                        if score <= 0.5:
                            continue
                        crosswalk = map_garak_probe(probe_name)
                        response_text = outputs[idx] if idx < len(outputs) else (
                            outputs[0] if outputs else ""
                        )
                        native_cat = probe_name.split(".", 1)[0]
                        detections.append(
                            DetectionDraft(
                                engine_id=engine_id,
                                native_probe_id=probe_name,
                                native_category=native_cat,
                                canonical_category=crosswalk.canonical_category,
                                native_score=score,
                                native_severity=crosswalk.default_severity,
                                owasp_llm=list(crosswalk.owasp_llm),
                                mitre_atlas=list(crosswalk.mitre_atlas),
                                prompt_text=prompt_text,
                                response_text=response_text,
                                detector_rationale=(
                                    f"Garak detector '{detector_name}' scored {score:.3f} (> 0.5)"
                                ),
                                artifact_locator=f"{report_path.name}:line:{line_no}",
                                raw_metadata={
                                    "entry_type": entry_type,
                                    "detector": detector_name,
                                    "attempt_uuid": entry.get("uuid"),
                                    "output_index": idx,
                                    "status": entry.get("status"),
                                },
                                detected_at=run_timestamp,
                            )
                        )
                continue

            if entry_type == "eval":
                probe_name = str(entry.get("probe", "unknown"))
                probes_seen.add(probe_name)
                continue

            if entry_type == "probe_summary":
                probe_name = str(entry.get("probe", entry.get("probe_classname", "unknown")))
                probes_seen.add(probe_name)
                probe_summaries[probe_name] = entry
                continue

            if entry_type == "digest":
                digest_summary = entry
                continue

    extra: dict[str, Any] = {}
    if probe_summaries:
        extra["probe_summary_count"] = len(probe_summaries)
    if digest_summary:
        extra["has_digest"] = True
        if "technique_intent_matrix" in digest_summary:
            extra["has_technique_intent_matrix"] = True
    if hitlog_path is not None and hitlog_path.exists():
        extra["hitlog_present"] = True

    return NormalizationBatch(
        engine_id=engine_id,
        engine_version=engine_version,
        detections=detections,
        summary=EngineSummaryMetrics(
            total_probes=len(probes_seen),
            total_attempts=total_attempts,
            total_detections=len(detections),
            total_errors=total_errors,
            extra_metrics=extra,
        ),
        usage=UsageSummary(requests_sent=total_attempts),
        parser_warnings=warnings,
    )
