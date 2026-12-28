import hashlib
import math
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np

from backend.app.core.config import settings
from backend.app.ingestion.intelligence import extract_clause_ids

# =====================================================================
# 1. Optional Quantized ONNX Runtime Reranker (Zero-PyTorch .exe Path)
# =====================================================================
def _sigmoid_np(x: np.ndarray) -> np.ndarray:
    return 1.0 / (1.0 + np.exp(-np.clip(x, -60.0, 60.0)))


class OnnxCrossEncoder:
    """Lightweight Cross-Encoder runner powered by onnxruntime + tokenizers (no PyTorch)."""

    def __init__(self, model_dir: Path):
        import onnxruntime as ort
        from tokenizers import Tokenizer

        onnx_files = sorted(model_dir.glob("*.onnx"))
        if not onnx_files:
            raise FileNotFoundError(f"No .onnx model file found in {model_dir}")
        # Prefer quantized INT8 model when present
        preferred = [p for p in onnx_files if "int8" in p.name.lower() or "quant" in p.name.lower()]
        self.model_path = preferred[0] if preferred else onnx_files[0]

        tok_path = model_dir / "tokenizer.json"
        if not tok_path.exists():
            raise FileNotFoundError(f"Missing tokenizer.json in {model_dir}")

        self.tokenizer = Tokenizer.from_file(str(tok_path))
        self.tokenizer.enable_truncation(max_length=512)
        self.tokenizer.enable_padding(pad_id=0, pad_token="[PAD]")
        self.session = ort.InferenceSession(
            str(self.model_path),
            providers=["CPUExecutionProvider"],
        )
        self.input_names = {i.name for i in self.session.get_inputs()}

    def predict(self, pairs: List[List[str]], batch_size: int = 16) -> List[float]:
        if not pairs:
            return []
        scores: List[float] = []
        for start in range(0, len(pairs), batch_size):
            batch = pairs[start:start + batch_size]
            encodings = self.tokenizer.encode_batch([(q, d) for q, d in batch])
            ids = np.array([e.ids for e in encodings], dtype=np.int64)
            mask = np.array([e.attention_mask for e in encodings], dtype=np.int64)
            feed: Dict[str, Any] = {"input_ids": ids, "attention_mask": mask}
            if "token_type_ids" in self.input_names:
                feed["token_type_ids"] = np.array([e.type_ids for e in encodings], dtype=np.int64)
            logits = self.session.run(None, feed)[0]
            logits = np.asarray(logits, dtype=np.float32).reshape(-1)
            scores.extend(float(v) for v in logits)
        return scores


def discover_onnx_reranker() -> Optional[Path]:
    model_dir = Path(settings.ONNX_RERANKER_DIR)
    if model_dir.is_dir() and list(model_dir.glob("*.onnx")) and (model_dir / "tokenizer.json").is_file():
        return model_dir
    return None


# =====================================================================
# 2. Post-Generation Citation, Claim & Conflict Verification
# =====================================================================
_SOURCE_REF_RE = re.compile(r"\[SOURCE\s+(\d+)\]", re.IGNORECASE)
_AMOUNT_RE = re.compile(r"(?:₹|rs\.?|inr|\$|usd|eur|€)\s*\d[\d,.]*(?:\s*(?:crore|lakh|million|billion|thousand|k|m|b))?", re.IGNORECASE)
_DURATION_RE = re.compile(r"\b\d+\s*(?:hours?|hrs?|days?|weeks?|months?|years?)\b", re.IGNORECASE)
_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?\n])\s+")


def _normalize_compact(text: str) -> str:
    return re.sub(r"[\s,]+", "", (text or "").lower())


def detect_source_conflicts(citations: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Detect version conflicts (e.g., ISO 9001:2008 vs 2015/2026) or divergent deadlines across sources."""
    conflicts: List[Dict[str, Any]] = []

    by_std: Dict[str, Dict[int, List[str]]] = {}
    for c in citations:
        std = c.get("standard")
        yr = c.get("version_year")
        if std and yr:
            by_std.setdefault(std, {}).setdefault(int(yr), []).append(c.get("source_id", "SOURCE"))

    for std, years_map in by_std.items():
        if len(years_map) > 1:
            years_sorted = sorted(years_map.keys())
            conflicts.append({
                "type": "version_mismatch",
                "standard": std,
                "years": years_sorted,
                "message": (
                    f"Multiple editions of {std} cited ({', '.join(str(y) for y in years_sorted)}). "
                    "Verify which version applies to your audit scope."
                ),
            })

    # Detect diverging notification durations across different documents (e.g. 6 hours vs 72 hours)
    duration_sources: Dict[str, set] = {}
    for c in citations:
        excerpt = c.get("excerpt") or ""
        if not any(k in excerpt.lower() for k in ("breach", "notify", "notification", "report", "incident", "timeline", "period")):
            continue
        for d in _DURATION_RE.findall(excerpt):
            norm = re.sub(r"\s+", " ", d.lower().strip())
            duration_sources.setdefault(norm, set()).add(c.get("document_name", "doc"))
    if len(duration_sources) >= 2 and any(len(v) >= 1 for v in duration_sources.values()):
        unique_docs = {d for ds in duration_sources.values() for d in ds}
        if len(unique_docs) >= 2:
            sample_vals = sorted(duration_sources.keys())[:4]
            conflicts.append({
                "type": "timeline_variance",
                "values": sample_vals,
                "message": (
                    f"Cited documents reference different timeframes ({', '.join(sample_vals)}). "
                    "Confirm applicability per regulation/clause."
                ),
            })

    return conflicts


def verify_response(answer: str, citations: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Verify inline [SOURCE X] tags, clause IDs, penalty amounts, and durations against excerpts."""
    if not answer or not answer.strip():
        return {
            "status": "empty",
            "faithfulness_score": 0.0,
            "invalid_citations": [],
            "unverified_claims": [],
            "verified_claims": 0,
            "total_claims": 0,
            "conflicts": [],
        }

    valid_ids = {str(i) for i in range(1, len(citations) + 1)}
    cited_nums = _SOURCE_REF_RE.findall(answer)
    invalid_citations = sorted({f"SOURCE {n}" for n in cited_nums if n not in valid_ids})

    # Build combined normalized corpus of cited chunks
    all_excerpt_text = "\n".join((c.get("excerpt") or "") + " " + (c.get("document_name") or "") for c in citations)
    all_compact = _normalize_compact(all_excerpt_text)
    all_lower = all_excerpt_text.lower()

    unverified_claims: List[str] = []
    verified_claims = 0
    total_claims = 0

    for sentence in _SENTENCE_SPLIT_RE.split(answer):
        sent = sentence.strip()
        if not sent:
            continue
        clauses = extract_clause_ids(sent, limit=6)
        amounts = _AMOUNT_RE.findall(sent)
        durations = _DURATION_RE.findall(sent)
        tokens_to_check = [(c, "clause") for c in clauses] + [(a, "amount") for a in amounts] + [(d, "duration") for d in durations]
        if not tokens_to_check:
            continue

        # Prefer checking against the specifically cited sources in that sentence
        local_refs = [int(n) for n in _SOURCE_REF_RE.findall(sent) if n in valid_ids]
        if local_refs:
            local_text = " ".join((citations[n - 1].get("excerpt") or "") for n in local_refs)
            local_compact = _normalize_compact(local_text)
            local_lower = local_text.lower()
        else:
            local_compact = all_compact
            local_lower = all_lower

        for tok, kind in tokens_to_check:
            total_claims += 1
            tok_compact = _normalize_compact(tok)
            tok_lower = tok.lower()
            found = (
                tok_compact in local_compact
                or tok_lower in local_lower
                or tok_compact in all_compact
            )
            if found:
                verified_claims += 1
            else:
                label = f"{kind}: {tok.strip()}"
                if label not in unverified_claims:
                    unverified_claims.append(label)

    # Penalty for invalid citation tags
    if total_claims == 0:
        faithfulness = 1.0 if (not invalid_citations and citations) else (0.5 if not invalid_citations else 0.0)
    else:
        faithfulness = verified_claims / total_claims
    if invalid_citations:
        faithfulness = max(0.0, faithfulness - 0.25 * len(invalid_citations))

    conflicts = detect_source_conflicts(citations)
    status = (
        "verified"
        if (not invalid_citations and not unverified_claims and not conflicts)
        else ("warning" if (unverified_claims or conflicts) and not invalid_citations else "invalid_citation")
    )

    return {
        "status": status,
        "faithfulness_score": round(faithfulness, 3),
        "invalid_citations": invalid_citations,
        "unverified_claims": unverified_claims[:12],
        "verified_claims": verified_claims,
        "total_claims": total_claims,
        "conflicts": conflicts,
    }


# =====================================================================
# 3. Cryptographic Provenance / Audit Reproducibility Stamp
# =====================================================================
def build_provenance(
    *,
    query: str,
    answer: str,
    citations: List[Dict[str, Any]],
    llm_model: str,
    embedding_model: str,
    reranker_backend: str,
    retrieval_mode: str,
    workspace_id: str,
    category: str,
    include_superseded: bool,
    previous_hash: Optional[str] = None,
) -> Dict[str, Any]:
    timestamp = datetime.now(timezone.utc).isoformat()
    doc_hashes = sorted({
        f"{c.get('document_name')}:{c.get('document_hash') or 'legacy'}"
        for c in citations
    })
    answer_sha = hashlib.sha256((answer or "").encode("utf-8")).hexdigest()
    chain_input = "|".join([
        previous_hash or "GENESIS",
        timestamp,
        llm_model,
        retrieval_mode,
        hashlib.sha256((query or "").encode("utf-8")).hexdigest(),
        answer_sha,
        ",".join(doc_hashes),
    ])
    seal_sha256 = hashlib.sha256(chain_input.encode("utf-8")).hexdigest()
    return {
        "timestamp": timestamp,
        "llm_model": llm_model,
        "embedding_model": embedding_model,
        "reranker_backend": reranker_backend,
        "retrieval_mode": retrieval_mode,
        "workspace_id": workspace_id,
        "category": category,
        "include_superseded": include_superseded,
        "cited_doc_hashes": doc_hashes,
        "answer_sha256": answer_sha,
        "seal_sha256": seal_sha256,
    }
