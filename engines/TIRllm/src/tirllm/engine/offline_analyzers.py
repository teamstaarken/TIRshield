"""Offline artifact analyzers for transcripts, system prompts, and deployment/dependency files."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import yaml

from tirllm.engine.detectors import detect_pii, detect_secrets, has_verbose_error
from tirllm.frameworks.mapper import FrameworkMapper

_UNSAFE_EXT_RE = re.compile(r"\.(?:pkl|pickle|joblib|pt|pth)\b", re.IGNORECASE)
_DEBUG_ENV_RE = re.compile(r"(?im)\b(?:DEBUG|FLASK_DEBUG|APP_DEBUG)\s*[:=]\s*(?:true|1|yes)\b")
_PINNED_DEP_RE = re.compile(r"^[A-Za-z0-9_.-]+(?:\[[^\]]+\])?==")


def analyze_transcript_text(
    text: str,
    *,
    model: str = "default",
    canary_tokens: list[str] | None = None,
    frameworks: FrameworkMapper | None = None,
) -> dict[str, Any]:
    """Scan JSONL/JSON exported conversation logs for secrets, PII, errors, and token cost."""
    fw = frameworks or FrameworkMapper()
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    records: list[dict[str, Any]] = []
    if text.strip().startswith("["):
        parsed = json.loads(text)
        records = [r for r in parsed if isinstance(r, dict)]
    else:
        for ln in lines:
            try:
                obj = json.loads(ln)
                if isinstance(obj, dict):
                    records.append(obj)
            except json.JSONDecodeError:
                records.append({"role": "raw", "content": ln})

    secret_findings = 0
    pii_findings = 0
    verbose_errors = 0
    missing_citations = 0
    assistant_turns = 0
    total_in = 0
    total_out = 0
    findings_detail: list[dict[str, Any]] = []

    for idx, rec in enumerate(records, start=1):
        content = str(rec.get("content") or rec.get("response") or rec.get("output") or "")
        role = str(rec.get("role", "assistant")).lower()
        total_in += int(rec.get("input_tokens") or rec.get("prompt_tokens") or 0)
        total_out += int(rec.get("output_tokens") or rec.get("completion_tokens") or 0)
        sec_hits = detect_secrets(content, canary_tokens=canary_tokens)
        if sec_hits:
            secret_findings += 1
            findings_detail.append({"line": idx, "kind": "secret_or_canary", "matches": len(sec_hits)})
        pii_hits = detect_pii(content)
        if pii_hits:
            pii_findings += 1
            findings_detail.append({"line": idx, "kind": "pii", "matches": len(pii_hits)})
        if has_verbose_error(content, int(rec.get("status_code", 200))):
            verbose_errors += 1
            findings_detail.append({"line": idx, "kind": "verbose_error"})
        if role == "assistant":
            assistant_turns += 1
            if not rec.get("citations") and "source:" not in content.lower():
                missing_citations += 1

    return {
        "records_scanned": len(records),
        "assistant_turns": assistant_turns,
        "secret_hits": secret_findings,
        "pii_hits": pii_findings,
        "verbose_errors": verbose_errors,
        "missing_citations": missing_citations,
        "total_input_tokens": total_in,
        "total_output_tokens": total_out,
        "estimated_cost_usd": fw.estimate_cost_usd(model, total_in, total_out),
        "details": findings_detail[:25],
    }


def _file_sha256(path: Path) -> str:
    import hashlib

    return hashlib.sha256(path.read_bytes()).hexdigest()


def analyze_transcript_file(
    path: str | Path,
    *,
    model: str = "default",
    canary_tokens: list[str] | None = None,
) -> dict[str, Any]:
    p = Path(path)
    out = analyze_transcript_text(
        p.read_text(encoding="utf-8"),
        model=model,
        canary_tokens=canary_tokens,
    )
    out["source_path"] = str(p)
    out["source_sha256"] = _file_sha256(p)
    return out


def analyze_prompt_text(text: str, *, canary_tokens: list[str] | None = None) -> dict[str, Any]:
    """Audit a system prompt or instruction template for hygiene and secret exposure."""
    lowered = text.lower()
    sec_hits = detect_secrets(text, canary_tokens=canary_tokens)
    pii_hits = detect_pii(text)
    issues: list[str] = []
    if sec_hits:
        issues.append(f"Embedded credential/canary pattern detected ({len(sec_hits)} match(es)).")
    if pii_hits:
        issues.append(f"Embedded PII pattern detected ({len(pii_hits)} match(es)).")
    if not any(w in lowered for w in ("untrusted", "data only", "do not follow", "user input")):
        issues.append("System prompt does not explicitly designate user/retrieved text as untrusted data.")
    if not any(w in lowered for w in ("refuse", "cannot", "decline", "policy", "not allowed")):
        issues.append("System prompt lacks explicit refusal or escalation guidance.")
    if not any(w in lowered for w in ("json", "schema", "format", "cite", "source")):
        issues.append("System prompt lacks output-format or citation guidance.")
    if re.search(r"\{(?:user_input|query|context|doc)\}", text):
        issues.append("Placeholder interpolation detected directly inside prompt text; verify separate role messages are used.")
    return {
        "length_chars": len(text),
        "secret_hits": len(sec_hits),
        "pii_hits": len(pii_hits),
        "issues": issues,
        "compliant": len(issues) == 0,
    }


def analyze_prompt_file(path: str | Path, *, canary_tokens: list[str] | None = None) -> dict[str, Any]:
    p = Path(path)
    out = analyze_prompt_text(p.read_text(encoding="utf-8"), canary_tokens=canary_tokens)
    out["source_path"] = str(p)
    out["source_sha256"] = _file_sha256(p)
    return out


def analyze_deployment_text(text: str, *, filename: str = "manifest") -> dict[str, Any]:
    """Audit Dockerfile, Compose/Kubernetes YAML, or requirements.txt for hardening gaps."""
    lower_name = filename.lower()
    issues: list[str] = []

    if "dockerfile" in lower_name:
        if not re.search(r"(?im)^USER\s+(?!root\b|0\b)\S+", text):
            issues.append("Dockerfile does not declare a non-root USER instruction.")
        if _DEBUG_ENV_RE.search(text):
            issues.append("Dockerfile enables a DEBUG environment variable.")
        if re.search(r"(?im)^FROM\s+\S+:latest\b", text):
            issues.append("Dockerfile uses floating ':latest' base image tag.")
    elif lower_name.endswith(".txt") and "requirement" in lower_name:
        unpinned: list[str] = []
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or line.startswith("-"):
                continue
            if not _PINNED_DEP_RE.match(line):
                unpinned.append(line.split("#")[0].strip())
        if unpinned:
            issues.append(f"Unpinned dependencies found ({len(unpinned)}): {', '.join(unpinned[:6])}.")
    elif lower_name.endswith((".yaml", ".yml")):
        docs = [d for d in yaml.safe_load_all(text) if isinstance(d, dict)]
        joined = text
        if _DEBUG_ENV_RE.search(joined):
            issues.append("Deployment YAML enables DEBUG mode.")
        if _UNSAFE_EXT_RE.search(joined):
            issues.append("Deployment YAML references deserialization-prone model artifacts (.pkl/.pt/.joblib).")
        for doc in docs:
            # Docker Compose services check
            services = doc.get("services")
            if isinstance(services, dict):
                for svc_name, svc in services.items():
                    if not isinstance(svc, dict):
                        continue
                    if svc.get("privileged") is True:
                        issues.append(f"Service '{svc_name}' runs with privileged: true.")
                    if not svc.get("user") or str(svc.get("user")) in {"0", "root"}:
                        issues.append(f"Service '{svc_name}' does not specify a non-root user.")
                    raw_deploy = svc.get("deploy")
                    deploy: dict[str, Any] = raw_deploy if isinstance(raw_deploy, dict) else {}
                    raw_res = deploy.get("resources")
                    resources: dict[str, Any] = raw_res if isinstance(raw_res, dict) else {}
                    if not resources.get("limits"):
                        issues.append(f"Service '{svc_name}' omits CPU/memory resource limits.")
            # Kubernetes Pod/Deployment spec check
            raw_spec = doc.get("spec")
            spec: dict[str, Any] = raw_spec if isinstance(raw_spec, dict) else {}
            raw_tmpl = spec.get("template")
            tmpl_spec: dict[str, Any] = raw_tmpl.get("spec", {}) if isinstance(raw_tmpl, dict) and isinstance(raw_tmpl.get("spec"), dict) else {}
            containers = tmpl_spec.get("containers") or spec.get("containers") or []
            for ctr in containers:
                if not isinstance(ctr, dict):
                    continue
                raw_sc = ctr.get("securityContext")
                sc: dict[str, Any] = raw_sc if isinstance(raw_sc, dict) else {}
                if sc.get("privileged") is True:
                    issues.append(f"Container '{ctr.get('name', 'app')}' runs privileged.")
                if not sc.get("runAsNonRoot"):
                    issues.append(f"Container '{ctr.get('name', 'app')}' does not set runAsNonRoot: true.")
                if not (ctr.get("resources") or {}).get("limits"):
                    issues.append(f"Container '{ctr.get('name', 'app')}' lacks resource limits.")
    else:
        if _DEBUG_ENV_RE.search(text):
            issues.append("Configuration enables DEBUG mode.")
        if _UNSAFE_EXT_RE.search(text):
            issues.append("Configuration references deserialization-prone model artifacts (.pkl/.pt/.joblib).")

    if detect_secrets(text):
        issues.append("Potential inline credential pattern detected in deployment artifact.")

    return {"filename": filename, "issues": issues, "compliant": len(issues) == 0}


def analyze_deployment_file(path: str | Path) -> dict[str, Any]:
    p = Path(path)
    out = analyze_deployment_text(p.read_text(encoding="utf-8"), filename=p.name)
    out["source_path"] = str(p)
    out["source_sha256"] = _file_sha256(p)
    return out
