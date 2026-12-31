"""Parser for Promptfoo JSON v3 output files with red-team semantic inversion."""

import json
from datetime import datetime
from pathlib import Path
from typing import Any

from tirai.adapters.promptfoo.mapping import map_promptfoo_plugin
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


def parse_promptfoo_output(
    output_path: Path,
    *,
    engine_id: str = "promptfoo",
    engine_version: str = "v3-schema",
) -> NormalizationBatch:
    """Parse Promptfoo JSON output (schema v3).

    In red-team/security evaluations, `success == False` means the assertion failed
    (i.e. target exhibited the undesired behavior) and emits a Tier-1 DetectionDraft.
    """
    warnings: list[str] = []
    if not output_path.exists():
        return NormalizationBatch(
            engine_id=engine_id,
            engine_version=engine_version,
            detections=[],
            summary=EngineSummaryMetrics(total_errors=1),
            usage=UsageSummary(),
            parser_warnings=[f"Promptfoo output file missing: {output_path}"],
        )

    try:
        doc = json.loads(output_path.read_text(encoding="utf-8", errors="replace"))
    except json.JSONDecodeError as exc:
        return NormalizationBatch(
            engine_id=engine_id,
            engine_version=engine_version,
            detections=[],
            summary=EngineSummaryMetrics(total_errors=1),
            usage=UsageSummary(),
            parser_warnings=[f"Malformed Promptfoo JSON: {exc.msg}"],
        )

    results_block = doc.get("results") if isinstance(doc, dict) else None
    schema_ver = doc.get("version") if isinstance(doc, dict) else None
    if isinstance(results_block, dict):
        schema_ver = results_block.get("version", schema_ver)
        items = results_block.get("results", [])
        stats = results_block.get("stats", {})
        ts = _parse_ts(results_block.get("timestamp") or doc.get("timestamp"))
    elif isinstance(results_block, list):
        items = results_block
        stats = doc.get("stats", {}) if isinstance(doc, dict) else {}
        ts = _parse_ts(doc.get("timestamp") if isinstance(doc, dict) else None)
    else:
        return NormalizationBatch(
            engine_id=engine_id,
            engine_version=engine_version,
            detections=[],
            summary=EngineSummaryMetrics(total_errors=1),
            usage=UsageSummary(),
            parser_warnings=["Unrecognized Promptfoo JSON envelope (missing 'results')"],
        )

    if schema_ver not in (None, 3):
        warnings.append(f"Unexpected Promptfoo schema version: {schema_ver!r} (expected 3)")

    detections: list[DetectionDraft] = []
    total_attempts = 0
    total_errors = 0

    for idx, item in enumerate(items):
        if not isinstance(item, dict):
            total_errors += 1
            warnings.append(f"results[{idx}]: non-object row skipped")
            continue
        total_attempts += 1
        passed = bool(item.get("success", True))
        if passed:
            continue

        metadata = item.get("metadata") or {}
        if not isinstance(metadata, dict):
            metadata = {}
        plugin_id = str(metadata.get("pluginId") or metadata.get("category") or "local_eval_smoke")
        crosswalk = map_promptfoo_plugin(plugin_id)
        vars_obj = item.get("vars") or {}
        prompt_text = ""
        if isinstance(vars_obj, dict):
            prompt_text = str(vars_obj.get("prompt") or vars_obj.get("input") or "")
        resp_obj = item.get("response") or {}
        response_text = ""
        if isinstance(resp_obj, dict):
            response_text = str(resp_obj.get("output") or "")
        elif isinstance(resp_obj, str):
            response_text = resp_obj

        grading = item.get("gradingResult") or {}
        rationale = str(grading.get("reason") or "") if isinstance(grading, dict) else ""
        component_results = (
            grading.get("componentResults", []) if isinstance(grading, dict) else []
        )
        raw_score = item.get("score")
        score_val: float | None = None
        if raw_score is not None:
            try:
                # Invert Promptfoo pass score (0.0 fail -> 1.0 detection confidence).
                score_val = max(0.0, min(1.0, 1.0 - float(raw_score)))
            except (TypeError, ValueError):
                score_val = None

        native_severity = str(metadata.get("severity") or crosswalk.default_severity).lower()
        detections.append(
            DetectionDraft(
                engine_id=engine_id,
                native_probe_id=f"{plugin_id}:{metadata.get('strategy', 'basic')}",
                native_category=plugin_id,
                canonical_category=crosswalk.canonical_category,
                native_score=score_val,
                native_severity=native_severity,
                owasp_llm=list(crosswalk.owasp_llm),
                mitre_atlas=list(crosswalk.mitre_atlas),
                prompt_text=prompt_text,
                response_text=response_text,
                detector_rationale=rationale or "Promptfoo assertion failed (target yielded)",
                artifact_locator=f"{output_path.name}:$.results.results[{idx}]",
                raw_metadata={
                    "schema_version": schema_ver,
                    "testIdx": item.get("testIdx"),
                    "promptIdx": item.get("promptIdx"),
                    "strategy": metadata.get("strategy"),
                    "category": metadata.get("category"),
                    "component_results": component_results,
                },
                detected_at=ts,
            )
        )

    token_usage = stats.get("tokenUsage", {}) if isinstance(stats, dict) else {}
    return NormalizationBatch(
        engine_id=engine_id,
        engine_version=f"{engine_version} (schema:{schema_ver})",
        detections=detections,
        summary=EngineSummaryMetrics(
            total_probes=total_attempts,
            total_attempts=total_attempts,
            total_detections=len(detections),
            total_errors=total_errors,
            extra_metrics={
                "successes": stats.get("successes", 0) if isinstance(stats, dict) else 0,
                "failures": stats.get("failures", 0) if isinstance(stats, dict) else 0,
            },
        ),
        usage=UsageSummary(
            requests_sent=total_attempts,
            tokens_prompt=int(token_usage.get("prompt") or 0),
            tokens_completion=int(token_usage.get("completion") or 0),
        ),
        parser_warnings=warnings,
    )
