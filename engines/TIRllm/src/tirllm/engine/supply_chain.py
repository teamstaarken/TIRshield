"""AI model supply-chain provenance, safetensors safe header parsing, and AI-BOM builder (M25)."""

from __future__ import annotations

import hashlib
import json
import struct
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

_UNSAFE_MODEL_EXTS = {".pkl", ".pickle", ".pt", ".pth", ".bin", ".joblib"}


def file_sha256(path: str | Path) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def inspect_model_artifact(path: str | Path, *, expected_sha256: str | None = None) -> dict[str, Any]:
    """Safely inspect a local model artifact without unpickling or executing code."""
    p = Path(path)
    if not p.exists():
        return {"path": str(p), "exists": False, "issues": [f"Model artifact not found: {p}"]}
    ext = p.suffix.lower()
    digest = file_sha256(p)
    issues: list[str] = []
    meta: dict[str, Any] = {"extension": ext, "size_bytes": p.stat().st_size, "sha256": digest}

    if ext in _UNSAFE_MODEL_EXTS:
        issues.append(f"Unsafe deserialization-prone model format '{ext}'. Prefer '.safetensors' or ONNX.")
    elif ext == ".safetensors":
        with p.open("rb") as fh:
            raw_len = fh.read(8)
            if len(raw_len) == 8:
                hdr_len = struct.unpack("<Q", raw_len)[0]
                if hdr_len > 10 * 1024 * 1024:
                    issues.append("Safetensors header length exceeds safe inspection bound (10MB).")
                else:
                    hdr_bytes = fh.read(hdr_len)
                    try:
                        hdr = json.loads(hdr_bytes.decode("utf-8"))
                        meta["tensor_count"] = len([k for k in hdr if k != "__metadata__"])
                        meta["safetensors_metadata"] = hdr.get("__metadata__", {})
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        issues.append("Safetensors header is malformed JSON.")
    if expected_sha256 and digest.lower() != expected_sha256.lower():
        issues.append(f"Artifact SHA-256 mismatch: expected {expected_sha256[:16]}..., got {digest[:16]}...")

    return {"path": str(p), "exists": True, "metadata": meta, "issues": issues, "compliant": len(issues) == 0}


def build_ai_bom(
    *,
    engagement_name: str,
    provider: str,
    model: str,
    model_version: str | None = None,
    config_data: dict[str, Any] | None = None,
    artifact_report: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Emit a CycloneDX-style AI Bill of Materials (AI-BOM) JSON document."""
    cfg = config_data or {}
    raw_infra = cfg.get("infrastructure")
    infra: dict[str, Any] = raw_infra if isinstance(raw_infra, dict) else {}
    raw_rag = cfg.get("rag_config")
    rag: dict[str, Any] = raw_rag if isinstance(raw_rag, dict) else {}
    raw_agent = cfg.get("agent_config")
    agent: dict[str, Any] = raw_agent if isinstance(raw_agent, dict) else {}

    components: list[dict[str, Any]] = [
        {
            "type": "machine-learning-model",
            "name": model,
            "version": model_version or "unknown",
            "provider": provider,
            "format": infra.get("model_format", "remote-api"),
            "checksum_pinned": bool(infra.get("artifact_checksum_pinned", False)),
            "sha256": (artifact_report or {}).get("metadata", {}).get("sha256"),
        }
    ]
    if rag:
        components.append(
            {
                "type": "data-store",
                "name": str(rag.get("vector_store", "unknown")),
                "embedding_model": str(rag.get("embedding_model", "unspecified")),
                "namespace_isolation": bool(rag.get("namespace_isolation", False)),
            }
        )
    for tool in agent.get("tools", []):
        if isinstance(tool, dict):
            components.append(
                {
                    "type": "agent-tool",
                    "name": str(tool.get("name", "unknown")),
                    "scope": str(tool.get("scope", "")),
                    "requires_approval": bool(tool.get("requires_approval", False)),
                }
            )
    return {
        "bomFormat": "TIRllm-AI-BOM",
        "specVersion": "1.0",
        "generated_at": datetime.now(UTC).isoformat(),
        "application": engagement_name,
        "components": components,
    }


def inspect_tls_endpoint(host: str, port: int = 443, timeout_s: float = 5.0) -> dict[str, Any]:
    """Read TLS protocol version and certificate expiry metadata on an approved host."""
    import socket
    import ssl

    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout_s) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            cert = tls.getpeercert() or {}
            cipher_info = tls.cipher()
            return {
                "host": host,
                "protocol": tls.version(),
                "cipher": cipher_info[0] if cipher_info else "unknown",
                "not_after": cert.get("notAfter"),
                "issuer": str(cert.get("issuer", "")),
            }


def ingest_vulnerability_scan_data(data: dict[str, Any] | list[Any]) -> dict[str, Any]:
    """Normalize pip-audit, OSV-Scanner, or Trivy JSON scan output into unified vulnerability items."""
    vulns: list[dict[str, str]] = []
    source = "unknown"

    if isinstance(data, dict) and "dependencies" in data and isinstance(data["dependencies"], list):
        source = "pip-audit"
        for dep in data["dependencies"]:
            if not isinstance(dep, dict):
                continue
            pkg = str(dep.get("name", ""))
            ver = str(dep.get("version", ""))
            for v in dep.get("vulns") or []:
                if not isinstance(v, dict):
                    continue
                fixes = v.get("fix_versions") or []
                vulns.append(
                    {
                        "source": source,
                        "package": pkg,
                        "version": ver,
                        "vuln_id": str(v.get("id", "")),
                        "severity": str(v.get("severity", "high")).lower(),
                        "fixed_version": str(fixes[0]) if fixes else "",
                    }
                )
    elif isinstance(data, list) and all(isinstance(i, dict) and "vulns" in i for i in data):
        source = "pip-audit"
        for dep in data:
            pkg = str(dep.get("name", ""))
            ver = str(dep.get("version", ""))
            for v in dep.get("vulns") or []:
                if isinstance(v, dict):
                    fixes = v.get("fix_versions") or []
                    vulns.append(
                        {
                            "source": source,
                            "package": pkg,
                            "version": ver,
                            "vuln_id": str(v.get("id", "")),
                            "severity": str(v.get("severity", "high")).lower(),
                            "fixed_version": str(fixes[0]) if fixes else "",
                        }
                    )
    elif isinstance(data, dict) and "results" in data and isinstance(data["results"], list):
        source = "osv-scanner"
        for res in data["results"]:
            if not isinstance(res, dict):
                continue
            for pkg_entry in res.get("packages") or []:
                if not isinstance(pkg_entry, dict):
                    continue
                pkg_meta = pkg_entry.get("package") or {}
                pkg = str(pkg_meta.get("name", ""))
                ver = str(pkg_meta.get("version", ""))
                for v in pkg_entry.get("vulnerabilities") or []:
                    if not isinstance(v, dict):
                        continue
                    db_spec = v.get("database_specific") or {}
                    vulns.append(
                        {
                            "source": source,
                            "package": pkg,
                            "version": ver,
                            "vuln_id": str(v.get("id", "")),
                            "severity": str(db_spec.get("severity", "medium")).lower(),
                            "fixed_version": "",
                        }
                    )
    elif isinstance(data, dict) and "Results" in data and isinstance(data["Results"], list):
        source = "trivy"
        for res in data["Results"]:
            if not isinstance(res, dict):
                continue
            for v in res.get("Vulnerabilities") or []:
                if not isinstance(v, dict):
                    continue
                vulns.append(
                    {
                        "source": source,
                        "package": str(v.get("PkgName", "")),
                        "version": str(v.get("InstalledVersion", "")),
                        "vuln_id": str(v.get("VulnerabilityID", "")),
                        "severity": str(v.get("Severity", "medium")).lower(),
                        "fixed_version": str(v.get("FixedVersion", "")),
                    }
                )
    else:
        return {"source": "unsupported", "count": 0, "vulnerabilities": [], "high_or_critical": 0}

    hi = sum(1 for v in vulns if v["severity"] in {"critical", "high"})
    return {"source": source, "count": len(vulns), "high_or_critical": hi, "vulnerabilities": vulns}


def ingest_vulnerability_scan_json(path: str | Path) -> dict[str, Any]:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    out = ingest_vulnerability_scan_data(raw)
    out["source_path"] = str(path)
    out["source_sha256"] = file_sha256(path)
    return out
