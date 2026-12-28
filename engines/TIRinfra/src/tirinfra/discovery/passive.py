"""Passive infrastructure discovery, deduplication, and asset fusion (M1)."""

from __future__ import annotations

import platform
import re
import subprocess

from tirinfra.classification.classifier import classify_asset
from tirinfra.classification.oui import normalize_mac
from tirinfra.core.models import AssetRecord, ServiceRecord
from tirinfra.core.scope import ScopeValidationResult
from tirinfra.importers.inventory import make_asset_id

_ARP_LINE_RE = re.compile(
    r"(?P<ip>(?:\d{1,3}\.){3}\d{1,3})\s+(?P<mac>(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2})"
)


def read_local_arp_cache() -> list[dict[str, str]]:
    """Safely read the OS ARP neighbor cache (passive local read, zero network traffic)."""
    cmd = ["arp", "-a"] if platform.system().lower() == "windows" else ["arp", "-an"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5, check=False)
    except (OSError, subprocess.SubprocessError):
        return []
    entries: list[dict[str, str]] = []
    for line in proc.stdout.splitlines():
        match = _ARP_LINE_RE.search(line)
        if not match:
            continue
        ip = match.group("ip")
        mac = normalize_mac(match.group("mac"))
        if mac in {"FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00"} or ip.endswith(".255"):
            continue
        entries.append({"ip": ip, "mac": mac, "vlan": "", "hostname": "", "interface": "local_arp"})
    return entries


def _merge_services(existing: list[ServiceRecord], incoming: list[ServiceRecord]) -> list[ServiceRecord]:
    by_key: dict[tuple[int, str], ServiceRecord] = {(s.port, s.protocol.lower()): s for s in existing}
    for svc in incoming:
        key = (svc.port, svc.protocol.lower())
        if key not in by_key:
            by_key[key] = svc
        else:
            cur = by_key[key]
            merged_headers = {**cur.http_headers, **svc.http_headers}
            merged_meta = {**cur.metadata, **svc.metadata}
            by_key[key] = cur.model_copy(
                update={
                    "service_name": svc.service_name if cur.service_name == "unknown" else cur.service_name,
                    "product": cur.product or svc.product,
                    "version": cur.version or svc.version,
                    "banner": cur.banner or svc.banner,
                    "tls_enabled": cur.tls_enabled or svc.tls_enabled,
                    "tls_version": cur.tls_version or svc.tls_version,
                    "tls_cipher": cur.tls_cipher or svc.tls_cipher,
                    "cert_subject": cur.cert_subject or svc.cert_subject,
                    "cert_issuer": cur.cert_issuer or svc.cert_issuer,
                    "cert_not_after": cur.cert_not_after or svc.cert_not_after,
                    "cert_self_signed": cur.cert_self_signed if cur.cert_self_signed is not None else svc.cert_self_signed,
                    "cert_key_bits": cur.cert_key_bits or svc.cert_key_bits,
                    "auth_required": cur.auth_required if cur.auth_required is not None else svc.auth_required,
                    "http_headers": merged_headers,
                    "metadata": merged_meta,
                }
            )
    return sorted(by_key.values(), key=lambda s: (s.port, s.protocol))


def merge_and_deduplicate_assets(
    engagement_id: str,
    sources: list[AssetRecord],
    arp_entries: list[dict[str, str]] | None = None,
    scope_result: ScopeValidationResult | None = None,
) -> list[AssetRecord]:
    """Deduplicate assets by IP (and enrich MAC/VLAN/zone/vendor/classification)."""
    by_ip: dict[str, AssetRecord] = {}
    for asset in sources:
        ip = asset.ip.strip()
        if not ip:
            continue
        if ip not in by_ip:
            by_ip[ip] = asset.model_copy(update={"engagement_id": engagement_id})
        else:
            cur = by_ip[ip]
            by_ip[ip] = cur.model_copy(
                update={
                    "mac": cur.mac or asset.mac,
                    "hostname": cur.hostname or asset.hostname,
                    "vendor": cur.vendor or asset.vendor,
                    "model": cur.model or asset.model,
                    "firmware_version": cur.firmware_version or asset.firmware_version,
                    "os_name": cur.os_name or asset.os_name,
                    "os_confidence": max(cur.os_confidence, asset.os_confidence),
                    "vlan": cur.vlan or asset.vlan,
                    "zone": cur.zone if cur.zone.value != "unknown" else asset.zone,
                    "physical_location": cur.physical_location or asset.physical_location,
                    "business_owner": cur.business_owner or asset.business_owner,
                    "services": _merge_services(cur.services, asset.services),
                    "config_facts": {**cur.config_facts, **asset.config_facts},
                    "classification_signals": list(
                        dict.fromkeys([*cur.classification_signals, *asset.classification_signals])
                    ),
                    "tags": list(dict.fromkeys([*cur.tags, *asset.tags])),
                }
            )

    for arp in arp_entries or []:
        ip = arp.get("ip", "").strip()
        if not ip:
            continue
        if scope_result and not scope_result.is_target_authorized(ip)[0]:
            continue
        if ip in by_ip:
            cur = by_ip[ip]
            by_ip[ip] = cur.model_copy(
                update={
                    "mac": cur.mac or normalize_mac(arp.get("mac", "")),
                    "vlan": cur.vlan or arp.get("vlan", ""),
                    "hostname": cur.hostname or arp.get("hostname", ""),
                }
            )
        else:
            mac = normalize_mac(arp.get("mac", ""))
            by_ip[ip] = AssetRecord(
                asset_id=make_asset_id(engagement_id, ip, mac),
                engagement_id=engagement_id,
                ip=ip,
                mac=mac,
                hostname=arp.get("hostname", ""),
                vlan=arp.get("vlan", ""),
                registered_in_baseline=False,
                classification_signals=["passive_arp"],
            )

    result: list[AssetRecord] = []
    for asset in sorted(by_ip.values(), key=lambda a: a.ip):
        if scope_result:
            vlan, zone = scope_result.resolve_vlan_zone(asset.ip)
            excluded = scope_result.is_excluded(asset.ip) or asset.excluded
            asset = asset.model_copy(
                update={
                    "vlan": asset.vlan or vlan,
                    "zone": asset.zone if asset.zone.value != "unknown" else zone,
                    "excluded": excluded,
                }
            )
        result.append(classify_asset(asset))
    return result
