from __future__ import annotations

"""
TIRad M30 (E1) — Enterprise SIEM & Security Platform Exporters.

Supports:
  - Splunk HEC-compatible JSON lines (`export_splunk_hec`)
  - Microsoft Sentinel Log Analytics table JSON (`export_sentinel_json`)
  - Elastic Security ECS NDJSON (`export_elastic_ecs`)
  - Generic RFC 5424 Syslog (`export_syslog_rfc5424`)
  - Threshold-gated signed Webhook payload builder & optional dispatcher
  - Incremental export cursor tracking (only exports new/changed fingerprints)
"""

import hashlib
import hmac
import json
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from tirad.core.schema import Finding, FindingStatus

SEV_ORDER = {"Info": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}


def _filter_incremental(findings: List[Finding], cursor_path: Optional[Path]) -> Tuple[List[Finding], Set[str]]:
    seen: Set[str] = set()
    if cursor_path and Path(cursor_path).exists():
        try:
            data = json.loads(Path(cursor_path).read_text(encoding="utf-8"))
            seen = {str(x) for x in (data.get("exported_keys") or [])}
        except (OSError, ValueError):
            seen = set()
    out: List[Finding] = []
    updated = set(seen)
    for f in findings:
        if f.status != FindingStatus.FAIL:
            continue
        key = f"{f.fingerprint}:{f.evidence_hash[:12]}"
        if key not in seen:
            out.append(f)
            updated.add(key)
    return out, updated


def _save_cursor(cursor_path: Optional[Path], keys: Set[str]) -> None:
    if cursor_path is None:
        return
    p = Path(cursor_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps({"updated_utc": datetime.now(timezone.utc).isoformat(), "exported_keys": sorted(keys)}, indent=2), encoding="utf-8")


def _base_event(f: Finding, engagement_id: str) -> Dict[str, Any]:
    d = f.to_dict()
    return {
        "engagement_id": engagement_id,
        "finding_id": d["finding_id"],
        "module": d["module"],
        "title": d["title"],
        "asset": d["asset"],
        "zone": d["zone"],
        "severity": d["severity"],
        "confidence": d["confidence"],
        "evidence_state": d["evidence_state"],
        "risk_score_10": d["risk_score_10"],
        "attack_path_ref": d["attack_path_ref"],
        "mitre_attack": d["mitre_attack"],
        "evidence_hash": d["evidence_hash"],
        "fingerprint": d["fingerprint"],
        "timestamp_utc": d["timestamp_utc"],
    }


def export_siem_bundle(
    findings: List[Finding],
    out_dir: Path,
    *,
    engagement_id: str,
    cursor_path: Optional[Path] = None,
) -> Dict[str, Any]:
    out_p = Path(out_dir)
    out_p.mkdir(parents=True, exist_ok=True)
    selected, updated_keys = _filter_incremental(findings, cursor_path)
    now_iso = datetime.now(timezone.utc).isoformat()

    # 1. Splunk HEC JSON lines
    splunk_p = out_p / "siem_splunk_hec.jsonl"
    splunk_lines = [
        json.dumps({"sourcetype": "tirad:finding", "source": "tirad", "event": _base_event(f, engagement_id)})
        for f in selected
    ]
    splunk_p.write_text("\n".join(splunk_lines) + ("\n" if splunk_lines else ""), encoding="utf-8")

    # 2. Microsoft Sentinel JSON payload
    sentinel_p = out_p / "siem_sentinel.json"
    sentinel_rows = [{"TimeGenerated": f.timestamp_utc, **_base_event(f, engagement_id)} for f in selected]
    sentinel_p.write_text(json.dumps({"table": "TIRadFindings_CL", "records": sentinel_rows}, indent=2), encoding="utf-8")

    # 3. Elastic Security ECS NDJSON
    elastic_p = out_p / "siem_elastic_ecs.ndjson"
    elastic_lines = [
        json.dumps({
            "@timestamp": f.timestamp_utc,
            "ecs": {"version": "8.11"},
            "event": {"kind": "alert", "module": "tirad", "category": ["configuration"], "severity": SEV_ORDER.get(f.severity.value, 1)},
            "host": {"name": f.asset},
            "rule": {"id": f.finding_id, "name": f.title},
            "tirad": _base_event(f, engagement_id),
        })
        for f in selected
    ]
    elastic_p.write_text("\n".join(elastic_lines) + ("\n" if elastic_lines else ""), encoding="utf-8")

    # 4. Generic RFC 5424 Syslog
    syslog_p = out_p / "siem_syslog.txt"
    pri_map = {"Critical": 130, "High": 131, "Medium": 132, "Low": 133, "Info": 134}
    sys_lines = [
        f"<{pri_map.get(f.severity.value, 134)}>1 {now_iso} tirad TIRad - {f.finding_id} "
        f"[tirad@0 eng=\"{engagement_id}\" state=\"{f.evidence_state.value}\" zone=\"{f.zone}\" "
        f"risk=\"{f.risk_score_10}\" path=\"{f.attack_path_ref}\"] {f.title} on {f.asset}"
        for f in selected
    ]
    syslog_p.write_text("\n".join(sys_lines) + ("\n" if sys_lines else ""), encoding="utf-8")

    _save_cursor(cursor_path, updated_keys)
    return {
        "exported_count": len(selected),
        "splunk_hec": str(splunk_p),
        "sentinel_json": str(sentinel_p),
        "elastic_ecs": str(elastic_p),
        "syslog_rfc5424": str(syslog_p),
    }


def build_signed_webhook_payload(
    findings: List[Finding],
    *,
    engagement_id: str,
    min_severity: str = "High",
    hmac_secret: Optional[str] = None,
) -> Dict[str, Any]:
    threshold = SEV_ORDER.get(min_severity.title(), 3)
    matched = [
        _base_event(f, engagement_id)
        for f in findings
        if f.status == FindingStatus.FAIL and SEV_ORDER.get(f.severity.value, 0) >= threshold
    ]
    body = {
        "schema": "tirad.webhook.v1",
        "engagement_id": engagement_id,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "min_severity": min_severity,
        "alert_count": len(matched),
        "findings": matched,
    }
    raw = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig = hmac.new(hmac_secret.encode("utf-8"), raw, hashlib.sha256).hexdigest() if hmac_secret else ""
    return {"payload": body, "body_bytes": raw, "hmac_sha256": sig}


def dispatch_webhook(
    url: str,
    webhook_envelope: Dict[str, Any],
    *,
    timeout: float = 5.0,
) -> Tuple[bool, str]:
    """Dispatch pre-built webhook envelope over HTTPS/HTTP (only when explicitly requested)."""
    if not url.lower().startswith(("https://", "http://")):
        return False, "Rejected unsupported webhook scheme (must be http/https)."
    headers = {"Content-Type": "application/json", "X-TIRad-Signature": webhook_envelope.get("hmac_sha256", "")}
    req = urllib.request.Request(url, data=webhook_envelope["body_bytes"], headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return 200 <= resp.status < 300, f"HTTP {resp.status}"
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"
