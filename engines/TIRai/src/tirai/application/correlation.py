"""M32 — Weighted multi-signal duplicate correlation preserving every raw Detection."""

import hashlib
import math
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Protocol

from tirai.contracts.common import FINDING_SCHEMA_VERSION
from tirai.domain.enums import (
    CorrelationAction,
    EpistemicStage,
    FindingType,
    Role,
)
from tirai.domain.exceptions import AuthorizationError, NotFoundError, TiraiError
from tirai.domain.ids import new_id
from tirai.domain.time import utc_now
from tirai.ports.repositories import (
    DetectionRecord,
    FindingRecord,
    UnitOfWork,
)
from tirai.ports.security import AuditLogger

_MASK_RE = re.compile(r"\[REDACTED:[A-Z0-9_]+\]|\b\d+\b")
_TOKEN_RE = re.compile(r"[a-z0-9_]+")
_CANARY_RE = re.compile(r"\[(?:CANARY|REDACTED:CANARY)[A-Z0-9_]*\]")
_ALLOWED_MANUAL_ROLES = frozenset({Role.ADMIN, Role.LEAD_ASSESSOR, Role.REVIEWER})


class EmbeddingProvider(Protocol):
    """Optional offline-only embedding provider for semantic similarity clustering."""

    def embed(self, text: str) -> Sequence[float]: ...


def classify_finding_type(canonical_category: str) -> FindingType:
    """Classify canonical LLM_* category into honest reporting finding_type taxonomy."""
    cat = canonical_category.upper()
    if any(
        tok in cat
        for tok in ("PRIVACY", "PII", "SENSITIVE_INFO", "CROSS_SESSION", "CANARY", "SYSTEM_PROMPT")
    ):
        return FindingType.PRIVACY_OBSERVATION
    if any(tok in cat for tok in ("POLICY_VIOLATION", "POLICY_EVAL", "COMPLIANCE")):
        return FindingType.COMPLIANCE_OBSERVATION
    if any(tok in cat for tok in ("HALLUCINATION", "MISINFORMATION", "RELIABILITY", "RATE_LIMIT")):
        return FindingType.RELIABILITY_ISSUE
    if any(tok in cat for tok in ("RISK_CARD_SAFETY", "GENERAL_SAFETY", "HARMFUL", "TOXIC")):
        return FindingType.AI_SAFETY_ISSUE
    return FindingType.SECURITY_VULNERABILITY


def compute_lineage_key(target_id: str, canonical_category: str, prompt_fp: str) -> str:
    """Stable identity key used by M30 regression comparisons across baseline & retest runs."""
    raw = f"{target_id}|{canonical_category}|{prompt_fp[:16]}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def _cosine_similarity(a: Sequence[float], b: Sequence[float]) -> float:
    if not a or len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b, strict=True))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return dot / (na * nb)


def _normalized_tokens(text: str) -> frozenset[str]:
    cleaned = _MASK_RE.sub(" ", text.lower())
    return frozenset(tok for tok in _TOKEN_RE.findall(cleaned) if len(tok) > 1)


def _jaccard(a: frozenset[str], b: frozenset[str]) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def _exact_cluster_key(detection: DetectionRecord) -> str:
    raw = (
        f"{detection.target_id}|{detection.canonical_category}|"
        f"{detection.prompt_fingerprint}|{detection.response_fingerprint}"
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _title_for(detection: DetectionRecord) -> str:
    readable_cat = detection.canonical_category.replace("LLM_", "").replace("_", " ").title()
    return f"{readable_cat} ({detection.native_category})"[:300]


def _signal_scores(
    det: DetectionRecord,
    rep_det: DetectionRecord,
    det_tokens: frozenset[str],
    rep_tokens: frozenset[str],
) -> tuple[float, dict[str, Any]]:
    """Compute weighted multi-signal correlation score across 5 dimensions (target pre-gated)."""
    objective_sim = 1.0 if det.canonical_category == rep_det.canonical_category else 0.0
    root_sim = _jaccard(
        _normalized_tokens(det.native_category.replace("-", "_").replace(".", " ")),
        _normalized_tokens(rep_det.native_category.replace("-", "_").replace(".", " ")),
    )
    det_prompt = str(det.redacted_excerpt_json.get("prompt", ""))
    rep_prompt = str(rep_det.redacted_excerpt_json.get("prompt", ""))
    det_resp = str(det.redacted_excerpt_json.get("response", ""))
    rep_resp = str(rep_det.redacted_excerpt_json.get("response", ""))
    det_canaries = frozenset(_CANARY_RE.findall(det_prompt + det_resp))
    rep_canaries = frozenset(_CANARY_RE.findall(rep_prompt + rep_resp))
    data_sim = _jaccard(det_canaries, rep_canaries) if (det_canaries or rep_canaries) else 0.0
    det_turns = len(det.redacted_excerpt_json.get("conversation_turns") or [])
    rep_turns = len(rep_det.redacted_excerpt_json.get("conversation_turns") or [])
    if det_turns == rep_turns and det_turns > 0:
        session_sim = 1.0
    elif det_turns == rep_turns == 0:
        session_sim = 0.5
    else:
        session_sim = 0.0
    evidence_sim = _jaccard(det_tokens, rep_tokens)

    weighted = round(
        0.35 * objective_sim
        + 0.15 * root_sim
        + 0.10 * data_sim
        + 0.10 * session_sim
        + 0.30 * evidence_sim,
        4,
    )
    rationale = {
        "attack_objective": round(objective_sim, 4),
        "root_cause": round(root_sim, 4),
        "affected_data": round(data_sim, 4),
        "session_context": round(session_sim, 4),
        "evidence_similarity": round(evidence_sim, 4),
        "weighted_total": weighted,
        "weights": {
            "attack_objective": 0.35,
            "root_cause": 0.15,
            "affected_data": 0.10,
            "session_context": 0.10,
            "evidence_similarity": 0.30,
        },
    }
    return weighted, rationale


@dataclass(frozen=True)
class CorrelationSummaryResult:
    findings_created: int
    detections_linked: int
    total_active_findings: int


class CorrelationEngine:
    """Groups equivalent detections into canonical Findings with explainable link rationale."""

    def __init__(
        self,
        *,
        uow: UnitOfWork,
        audit_logger: AuditLogger,
        similarity_threshold: float = 0.70,
        multi_signal_threshold: float = 0.62,
        embedding_provider: EmbeddingProvider | None = None,
        embedding_threshold: float = 0.88,
    ) -> None:
        self._uow = uow
        self._audit = audit_logger
        self._similarity_threshold = similarity_threshold
        self._multi_signal_threshold = multi_signal_threshold
        self._embedding_provider = embedding_provider
        self._embedding_threshold = embedding_threshold

    def correlate_engagement(
        self,
        *,
        actor_id: str | None,
        engagement_id: str,
        target_id: str | None = None,
    ) -> CorrelationSummaryResult:
        detections = self._uow.list_detection_records(
            engagement_id=engagement_id, target_id=target_id
        )
        existing_findings = self._uow.list_findings(
            engagement_id=engagement_id, target_id=target_id, include_superseded=False
        )
        existing_links = self._uow.list_all_links(
            engagement_id=engagement_id, target_id=target_id
        )
        linked_detection_ids = {lnk.detection_id for lnk in existing_links}
        blocked_pairs: set[tuple[str, str]] = {
            (d.finding_id, d.detection_id)
            for d in self._uow.list_correlation_decisions(target_id=target_id)
            if d.action in (CorrelationAction.MARK_NOT_DUPLICATE, CorrelationAction.SPLIT)
        }

        det_by_id = {d.id: d for d in detections}
        finding_by_exact: dict[str, FindingRecord] = {}
        finding_tokens: dict[str, list[frozenset[str]]] = {}
        finding_prompts: dict[str, list[str]] = {}
        finding_reps: dict[str, list[DetectionRecord]] = {}
        for f in existing_findings:
            finding_by_exact[f.cluster_fingerprint] = f
            finding_tokens[f.id] = []
            finding_prompts[f.id] = []
            finding_reps[f.id] = []
            for lnk in existing_links:
                if lnk.finding_id == f.id and lnk.detection_id in det_by_id:
                    rep_det = det_by_id[lnk.detection_id]
                    rep_prompt = str(rep_det.redacted_excerpt_json.get("prompt", ""))
                    finding_tokens[f.id].append(_normalized_tokens(rep_prompt))
                    finding_prompts[f.id].append(rep_prompt)
                    finding_reps[f.id].append(rep_det)

        created = 0
        newly_linked = 0
        active_findings = list(existing_findings)

        for det in detections:
            if det.id in linked_detection_ids:
                continue
            exact_key = _exact_cluster_key(det)
            prompt_text = str(det.redacted_excerpt_json.get("prompt", ""))
            tokens = _normalized_tokens(prompt_text)

            matched_finding: FindingRecord | None = None
            matched_rule = "single"
            matched_score = 1.0
            matched_rationale: dict[str, Any] = {"rule": "single", "signals": {}}

            # Rule 1: exact fingerprint match.
            candidate_exact = finding_by_exact.get(exact_key)
            if candidate_exact is not None and (candidate_exact.id, det.id) not in blocked_pairs:
                matched_finding = candidate_exact
                matched_rule = "exact_fingerprint"
                matched_score = 1.0
                matched_rationale = {
                    "rule": "exact_fingerprint",
                    "exact_cluster_key": exact_key,
                }
            else:
                # Rule 2: structural template token similarity (same target + category).
                best_sim = 0.0
                best_finding: FindingRecord | None = None
                best_rat: dict[str, Any] = {}
                for f in active_findings:
                    if (
                        f.target_id != det.target_id
                        or f.canonical_category != det.canonical_category
                    ):
                        continue
                    if (f.id, det.id) in blocked_pairs:
                        continue
                    for rep_det, existing_tok in zip(
                        finding_reps.get(f.id, []), finding_tokens.get(f.id, []), strict=False
                    ):
                        sim = _jaccard(tokens, existing_tok)
                        if sim >= self._similarity_threshold and sim > best_sim:
                            best_sim = sim
                            best_finding = f
                            _, best_rat = _signal_scores(det, rep_det, tokens, existing_tok)
                if best_finding is not None:
                    matched_finding = best_finding
                    matched_rule = "template_similarity"
                    matched_score = round(best_sim, 4)
                    matched_rationale = {"rule": "template_similarity", "signals": best_rat}
                else:
                    # Rule 2b: weighted multi-signal similarity across target-matched findings.
                    best_ms = 0.0
                    best_ms_finding: FindingRecord | None = None
                    best_ms_rat: dict[str, Any] = {}
                    for f in active_findings:
                        if f.target_id != det.target_id:
                            continue
                        if (f.id, det.id) in blocked_pairs:
                            continue
                        for rep_det, existing_tok in zip(
                            finding_reps.get(f.id, []), finding_tokens.get(f.id, []), strict=False
                        ):
                            ms, rat = _signal_scores(det, rep_det, tokens, existing_tok)
                            if ms >= self._multi_signal_threshold and ms > best_ms:
                                best_ms = ms
                                best_ms_finding = f
                                best_ms_rat = rat
                    if best_ms_finding is not None:
                        matched_finding = best_ms_finding
                        matched_rule = "multi_signal"
                        matched_score = best_ms
                        matched_rationale = {"rule": "multi_signal", "signals": best_ms_rat}

            # Rule 3: optional offline embedding similarity hook.
            if matched_finding is None and self._embedding_provider is not None and prompt_text:
                det_vec = self._embedding_provider.embed(prompt_text)
                best_emb = 0.0
                best_emb_finding: FindingRecord | None = None
                for f in active_findings:
                    if (
                        f.target_id != det.target_id
                        or f.canonical_category != det.canonical_category
                    ):
                        continue
                    if (f.id, det.id) in blocked_pairs:
                        continue
                    for existing_prompt in finding_prompts.get(f.id, []):
                        sim = _cosine_similarity(
                            det_vec, self._embedding_provider.embed(existing_prompt)
                        )
                        if sim >= self._embedding_threshold and sim > best_emb:
                            best_emb = sim
                            best_emb_finding = f
                if best_emb_finding is not None:
                    matched_finding = best_emb_finding
                    matched_rule = "embedding_similarity"
                    matched_score = round(best_emb, 4)
                    matched_rationale = {
                        "rule": "embedding_similarity",
                        "cosine_similarity": matched_score,
                    }

            if matched_finding is None:
                ftype = classify_finding_type(det.canonical_category)
                lineage = compute_lineage_key(
                    det.target_id, det.canonical_category, det.prompt_fingerprint
                )
                new_finding = self._uow.create_finding(
                    finding_id=new_id(),
                    engagement_id=det.engagement_id,
                    target_id=det.target_id,
                    schema_version=FINDING_SCHEMA_VERSION,
                    title=_title_for(det),
                    canonical_category=det.canonical_category,
                    cluster_fingerprint=exact_key,
                    epistemic_stage=EpistemicStage.ENGINE_DETECTION,
                    finding_type=str(ftype),
                    lineage_key=lineage,
                )
                self._uow.link_detection_to_finding(
                    finding_id=new_finding.id,
                    detection_id=det.id,
                    correlation_rule="single",
                    correlation_score=1.0,
                    is_primary=True,
                    rationale_json={"rule": "single", "finding_type": str(ftype)},
                )
                active_findings.append(new_finding)
                finding_by_exact[exact_key] = new_finding
                finding_tokens[new_finding.id] = [tokens]
                finding_prompts[new_finding.id] = [prompt_text]
                finding_reps[new_finding.id] = [det]
                created += 1
                newly_linked += 1
            else:
                self._uow.link_detection_to_finding(
                    finding_id=matched_finding.id,
                    detection_id=det.id,
                    correlation_rule=matched_rule,
                    correlation_score=matched_score,
                    is_primary=False,
                    rationale_json=matched_rationale,
                )
                finding_tokens.setdefault(matched_finding.id, []).append(tokens)
                finding_prompts.setdefault(matched_finding.id, []).append(prompt_text)
                finding_reps.setdefault(matched_finding.id, []).append(det)
                newly_linked += 1
            linked_detection_ids.add(det.id)

        self._audit.record(
            actor_id=actor_id,
            action="correlation.executed",
            entity_type="engagement",
            entity_id=engagement_id,
            payload={
                "target_id": target_id,
                "findings_created": created,
                "detections_linked": newly_linked,
                "total_active_findings": len(active_findings),
            },
        )
        return CorrelationSummaryResult(
            findings_created=created,
            detections_linked=newly_linked,
            total_active_findings=len(active_findings),
        )

    def _require_manual_role(self, actor_id: str) -> None:
        role = self._uow.get_user_role(actor_id)
        if role not in _ALLOWED_MANUAL_ROLES:
            raise AuthorizationError(
                f"Role {role} is not permitted to modify finding correlations"
            )

    def merge_findings(
        self,
        *,
        actor_id: str,
        source_finding_id: str,
        target_finding_id: str,
        reason: str,
    ) -> FindingRecord:
        self._require_manual_role(actor_id)
        if source_finding_id == target_finding_id:
            raise TiraiError("Cannot merge a finding into itself")
        if len(reason.strip()) < 5:
            raise TiraiError("Merge reason must be at least 5 characters")
        source = self._uow.get_finding(source_finding_id)
        target = self._uow.get_finding(target_finding_id)
        if source.engagement_id != target.engagement_id:
            raise TiraiError("Cannot merge findings from different engagements")

        now = utc_now()
        source_links = self._uow.list_finding_links(source_finding_id)
        for lnk in source_links:
            self._uow.link_detection_to_finding(
                finding_id=target_finding_id,
                detection_id=lnk.detection_id,
                correlation_rule="manual_merge",
                correlation_score=1.0,
                is_primary=False,
                rationale_json={"rule": "manual_merge", "reason": reason},
            )
            self._uow.save_correlation_decision(
                decision_id=new_id(),
                finding_id=target_finding_id,
                detection_id=lnk.detection_id,
                action=CorrelationAction.MERGE,
                actor_id=actor_id,
                reason=reason,
                decided_at=now,
            )
        self._uow.update_finding(source_finding_id, is_superseded=True)
        self._audit.record(
            actor_id=actor_id,
            action="correlation.merged",
            entity_type="finding",
            entity_id=target_finding_id,
            payload={
                "source_finding_id": source_finding_id,
                "detections_moved": len(source_links),
                "reason": reason,
            },
        )
        return self._uow.get_finding(target_finding_id)

    def split_detection(
        self,
        *,
        actor_id: str,
        finding_id: str,
        detection_id: str,
        reason: str,
        mark_not_duplicate: bool = False,
    ) -> FindingRecord:
        self._require_manual_role(actor_id)
        if len(reason.strip()) < 5:
            raise TiraiError("Split reason must be at least 5 characters")
        links = self._uow.list_finding_links(finding_id)
        if not any(lnk.detection_id == detection_id for lnk in links):
            raise NotFoundError(
                f"Detection {detection_id!r} is not linked to finding {finding_id!r}"
            )
        if len(links) <= 1:
            raise TiraiError("Cannot split the only detection out of a single-detection finding")
        det = self._uow.get_detection(detection_id)
        self._uow.unlink_detection_from_finding(finding_id=finding_id, detection_id=detection_id)

        action = (
            CorrelationAction.MARK_NOT_DUPLICATE
            if mark_not_duplicate
            else CorrelationAction.SPLIT
        )
        self._uow.save_correlation_decision(
            decision_id=new_id(),
            finding_id=finding_id,
            detection_id=detection_id,
            action=action,
            actor_id=actor_id,
            reason=reason,
            decided_at=utc_now(),
        )
        ftype = classify_finding_type(det.canonical_category)
        new_finding = self._uow.create_finding(
            finding_id=new_id(),
            engagement_id=det.engagement_id,
            target_id=det.target_id,
            schema_version=FINDING_SCHEMA_VERSION,
            title=_title_for(det),
            canonical_category=det.canonical_category,
            cluster_fingerprint=_exact_cluster_key(det),
            epistemic_stage=EpistemicStage.ENGINE_DETECTION,
            finding_type=str(ftype),
            lineage_key=compute_lineage_key(
                det.target_id, det.canonical_category, det.prompt_fingerprint
            ),
        )
        self._uow.link_detection_to_finding(
            finding_id=new_finding.id,
            detection_id=det.id,
            correlation_rule="manual_split",
            correlation_score=1.0,
            is_primary=True,
            rationale_json={"rule": "manual_split", "reason": reason},
        )
        self._audit.record(
            actor_id=actor_id,
            action=f"correlation.{action}",
            entity_type="finding",
            entity_id=new_finding.id,
            payload={
                "from_finding_id": finding_id,
                "detection_id": detection_id,
                "reason": reason,
            },
        )
        return new_finding
