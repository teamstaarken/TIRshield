"""XXE-safe Nmap XML (-oX) importer for offline ingestion of existing discovery scans."""

from __future__ import annotations

from pathlib import Path

from tirinfra.core.models import AssetRecord, ServiceRecord
from tirinfra.core.security import parse_xml_safely
from tirinfra.importers.inventory import make_asset_id


def import_nmap_xml(path: Path, engagement_id: str) -> list[AssetRecord]:
    """Parse Nmap XML safely using defusedxml (blocks XXE/entity expansion)."""
    root = parse_xml_safely(path)
    assets: list[AssetRecord] = []
    for host in root.findall("host"):
        status = host.find("status")
        if status is not None and status.attrib.get("state") not in {"up", "unknown", None}:
            continue
        ip = ""
        mac = ""
        vendor = ""
        for addr in host.findall("address"):
            atype = addr.attrib.get("addrtype", "")
            if atype in {"ipv4", "ipv6"} and not ip:
                ip = addr.attrib.get("addr", "")
            elif atype == "mac":
                mac = addr.attrib.get("addr", "").upper()
                vendor = addr.attrib.get("vendor", "")
        if not ip:
            continue

        hostname = ""
        hn_elem = host.find("hostnames/hostname")
        if hn_elem is not None:
            hostname = hn_elem.attrib.get("name", "")

        os_name = ""
        os_conf = 0.0
        os_match = host.find("os/osmatch")
        if os_match is not None:
            os_name = os_match.attrib.get("name", "")
            try:
                os_conf = min(1.0, float(os_match.attrib.get("accuracy", "0")) / 100.0)
            except ValueError:
                os_conf = 0.0

        services: list[ServiceRecord] = []
        for port_elem in host.findall("ports/port"):
            state_elem = port_elem.find("state")
            if state_elem is None or state_elem.attrib.get("state") != "open":
                continue
            port_num = int(port_elem.attrib.get("portid", "0"))
            if not (1 <= port_num <= 65535):
                continue
            proto = port_elem.attrib.get("protocol", "tcp").lower()
            svc = port_elem.find("service")
            svc_name = svc.attrib.get("name", "unknown") if svc is not None else "unknown"
            product = svc.attrib.get("product", "") if svc is not None else ""
            version = svc.attrib.get("version", "") if svc is not None else ""
            extrainfo = svc.attrib.get("extrainfo", "") if svc is not None else ""
            tunnel = svc.attrib.get("tunnel", "") if svc is not None else ""
            banner = " ".join(x for x in (product, version, extrainfo) if x).strip()
            services.append(
                ServiceRecord(
                    port=port_num,
                    protocol=proto,
                    service_name=svc_name,
                    product=product,
                    version=version,
                    banner=banner,
                    tls_enabled=(tunnel == "ssl" or port_num in {443, 636, 8443, 993, 995, 465}),
                )
            )

        assets.append(
            AssetRecord(
                asset_id=make_asset_id(engagement_id, ip, mac),
                engagement_id=engagement_id,
                ip=ip,
                mac=mac,
                hostname=hostname,
                vendor=vendor,
                os_name=os_name,
                os_confidence=os_conf,
                registered_in_baseline=False,
                services=services,
                classification_signals=["nmap_xml"],
            )
        )
    return assets
