"""Cloud-native & virtual firewall offline export adapters (Module M21).

Covers: AWS Network Firewall, Azure Firewall, Google Cloud NGFW,
Cloudflare One / Gateway, and VMware NSX Distributed Firewall.
"""

from __future__ import annotations

from typing import Any

from tirfirewall.adapters.base import AdapterCapabilities, ConfigSource, FirewallAdapter
from tirfirewall.adapters.helpers import make_asset_id
from tirfirewall.core.constants import AdapterSupportTier, AssessmentProfile, ZoneCategory
from tirfirewall.core.models import (
    AssetInfo,
    CloudConfig,
    FirewallRule,
    LoggingConfig,
    NormalizedFirewallConfig,
    SecurityZone,
)
from tirfirewall.security.safe_io import parse_json_safe, parse_yaml_safe


def _load_structured(source: ConfigSource) -> dict[str, Any]:
    text = source.redacted_text.lstrip()
    if text.startswith("{"):
        data = parse_json_safe(text)
    else:
        data = parse_yaml_safe(text)
    return data if isinstance(data, dict) else {"raw": data}


class CloudFirewallAdapter(FirewallAdapter):
    """Unified offline export adapter for AWS, Azure, GCP, Cloudflare, and VMware NSX firewalls."""

    adapter_id = "cloud_firewall_json"
    vendor_name = "Multi-Cloud"
    platform_name = "Cloud-Native Firewall Export"
    capabilities = AdapterCapabilities(
        vendor="Multi-Cloud",
        platform="AWS Network Firewall / Azure Firewall / GCP NGFW / Cloudflare Gateway / VMware NSX DFW",
        support_tier=AdapterSupportTier.BETA,
        assessment_profile=AssessmentProfile.CLOUD_FIREWALL,
        config_formats=["json", "yaml", "yml"],
        config_upload=True,
        api_collection="read_only_connector",
        ssh_collection="unsupported",
        netconf_collection="unsupported",
        hit_counters=False,
        nat_correlation=True,
        cloud_assessment=True,
        is_cloud=True,
        is_virtual=True,
        known_limitations=[
            "Supports offline JSON/YAML API/IaC configuration exports.",
            "Live cloud API polling requires cloud SDK credentials and read-only IAM roles (configured out-of-band).",
        ],
    )

    def detect_vendor(self, source: ConfigSource) -> float:
        text = source.redacted_text[:16000]
        if any(k in text for k in ('"FirewallPolicy"', "aws:network-firewall", '"StatelessDefaultActions"', '"SubnetMappings"')):
            return 0.85
        if any(k in text for k in ("Microsoft.Network/azureFirewalls", '"azure_firewall"', '"threatIntelMode"', '"intrusionDetection"')):
            return 0.85
        if any(k in text for k in ("compute.googleapis.com", '"gcp_ngfw"', '"firewallPolicy"', '"networkFirewallPolicies"')):
            return 0.85
        if any(k in text for k in ('"cloudflare_gateway"', "zero_trust", '"gateway_rules"')):
            return 0.85
        if any(k in text for k in ('"vmware_nsx"', '"distributed_firewall"', "NSX", '"applied_to"')):
            return 0.85
        return 0.0

    def detect_platform(self, source: ConfigSource) -> str:
        t = source.redacted_text[:16000].lower()
        if "microsoft.network/azurefirewalls" in t or "azure_firewall" in t:
            return "Azure Firewall"
        if "compute.googleapis.com" in t or "gcp_ngfw" in t or "networkfirewallpolicies" in t:
            return "Google Cloud NGFW"
        if "cloudflare_gateway" in t or "zero_trust" in t:
            return "Cloudflare One / Gateway"
        if "vmware_nsx" in t or "distributed_firewall" in t:
            return "VMware NSX Distributed Firewall"
        return "AWS Network Firewall"

    def parse_configuration(self, source: ConfigSource) -> dict[str, Any]:
        return {"data": _load_structured(source), "platform": self.detect_platform(source), "_warnings": [], "_unparsed_sections": []}

    def normalize_configuration(self, parsed: dict[str, Any], source: ConfigSource) -> NormalizedFirewallConfig:
        data: dict[str, Any] = parsed["data"]
        platform: str = parsed["platform"]

        if platform == "Azure Firewall":
            return self._norm_azure(data, source)
        if platform == "Google Cloud NGFW":
            return self._norm_gcp(data, source)
        if platform == "Cloudflare One / Gateway":
            return self._norm_cloudflare(data, source)
        if platform == "VMware NSX Distributed Firewall":
            return self._norm_nsx(data, source)
        return self._norm_aws(data, source)

    def _norm_aws(self, data: dict[str, Any], source: ConfigSource) -> NormalizedFirewallConfig:
        fw = data.get("Firewall", data)
        pol = data.get("FirewallPolicy", data.get("policy", {}))
        name = str(fw.get("FirewallName") or data.get("name") or "aws-netfw")
        arn = fw.get("FirewallArn")
        subnets = fw.get("SubnetMappings", [])
        enc = fw.get("EncryptionConfiguration", {})
        log_cfg_raw = data.get("LoggingConfiguration", {}).get("LogDestinationConfigs", [])
        log_dests = [str(c.get("LogDestination", {})) for c in log_cfg_raw]
        log_types = [str(c.get("LogType", "")) for c in log_cfg_raw]
        rules: list[FirewallRule] = []
        for idx, rg in enumerate(data.get("StatefulRules", data.get("rules", [])), start=1):
            hdr = rg.get("Header", rg)
            act_raw = str(rg.get("Action") or hdr.get("action") or "PASS").lower()
            action = "allow" if act_raw in ("pass", "allow", "accept") else "deny"
            rules.append(
                FirewallRule(
                    rule_id=str(rg.get("RuleOptions", {}).get("sid") or idx),
                    name=str(rg.get("name") or f"aws-rule-{idx}"),
                    order=idx,
                    source_zones=["cloud"],
                    destination_zones=["cloud"],
                    source_addresses=[str(hdr.get("Source") or hdr.get("source") or "ANY")],
                    destination_addresses=[str(hdr.get("Destination") or hdr.get("destination") or "ANY")],
                    services=[f"{hdr.get('Protocol', 'IP')}/{hdr.get('DestinationPort', 'ANY')}"],
                    action=action,
                    logging_enabled="ALERT" in log_types or "FLOW" in log_types,
                    raw_snippet=f"AWS Rule {idx}: {hdr}",
                )
            )
        iam_wild = [str(p) for p in data.get("iam_wildcard_principals", [])]
        return NormalizedFirewallConfig(
            asset=AssetInfo(
                asset_id=make_asset_id("AWS", name, source.raw_sha256, source.asset_id),
                vendor="AWS",
                platform="AWS Network Firewall",
                hostname=name,
                os_family="AWS",
                assessment_profile=AssessmentProfile.CLOUD_FIREWALL,
                is_cloud=True,
                is_virtual=True,
                region_or_site=data.get("region"),
                environment=source.environment,
                criticality=source.criticality,
            ),
            zones=[SecurityZone(name="cloud", category=ZoneCategory.CLOUD)],
            rules=rules,
            logging=LoggingConfig(
                log_forwarding_enabled=bool(log_dests),
                siem_destinations=log_dests,
                siem_delivery_verified=None,
            ),
            cloud=CloudConfig(
                provider="aws",
                firewall_name=name,
                region=data.get("region"),
                resource_arn_or_id=arn,
                stateless_default_actions=list(pol.get("StatelessDefaultActions", [])),
                stateless_fragment_default_actions=list(pol.get("StatelessFragmentDefaultActions", [])),
                stateful_rule_order=pol.get("StatefulEngineOptions", {}).get("RuleOrder", pol.get("RuleOrder")),
                logging_destinations=log_dests,
                log_types_enabled=log_types,
                encryption_at_rest_kms=bool(enc.get("Type")) if enc else None,
                customer_managed_key=enc.get("Type") == "CUSTOMER_KMS" if enc else None,
                delete_protection_enabled=fw.get("DeleteProtection"),
                subnet_change_protection=fw.get("SubnetChangeProtection"),
                az_count=len(subnets) if subnets else data.get("az_count"),
                iam_wildcard_principals=iam_wild,
                raw_metadata={"subnet_count": len(subnets)},
            ),
        )

    def _norm_azure(self, data: dict[str, Any], source: ConfigSource) -> NormalizedFirewallConfig:
        props = data.get("properties", data)
        name = str(data.get("name") or "azure-firewall")
        idps = props.get("intrusionDetection", {}).get("mode") if isinstance(props.get("intrusionDetection"), dict) else props.get("idps_mode")
        ti = props.get("threatIntelMode") or props.get("threat_intel_mode")
        rules: list[FirewallRule] = []
        for idx, r in enumerate(props.get("rules", data.get("rules", [])), start=1):
            rules.append(
                FirewallRule(
                    rule_id=str(r.get("id", idx)),
                    name=str(r.get("name", f"az-rule-{idx}")),
                    order=idx,
                    source_zones=["cloud"],
                    destination_zones=["cloud"],
                    source_addresses=list(r.get("sourceAddresses", ["*"])),
                    destination_addresses=list(r.get("destinationAddresses", ["*"])),
                    services=list(r.get("destinationPorts", ["*"])),
                    action="allow" if str(r.get("action", "Allow")).lower() == "allow" else "deny",
                    raw_snippet=f"Azure Rule {r.get('name', idx)}",
                )
            )
        log_dests = list(props.get("diagnostic_destinations", data.get("logging_destinations", [])))
        return NormalizedFirewallConfig(
            asset=AssetInfo(
                asset_id=make_asset_id("Azure", name, source.raw_sha256, source.asset_id),
                vendor="Microsoft Azure",
                platform="Azure Firewall",
                hostname=name,
                os_family="Azure",
                assessment_profile=AssessmentProfile.CLOUD_FIREWALL,
                is_cloud=True,
                is_virtual=True,
                region_or_site=data.get("location"),
                environment=source.environment,
                criticality=source.criticality,
            ),
            zones=[SecurityZone(name="cloud", category=ZoneCategory.CLOUD)],
            rules=rules,
            logging=LoggingConfig(
                log_forwarding_enabled=bool(log_dests),
                siem_destinations=log_dests,
                siem_delivery_verified=None,
            ),
            cloud=CloudConfig(
                provider="azure",
                firewall_name=name,
                region=data.get("location"),
                resource_arn_or_id=data.get("id"),
                idps_mode=idps,
                threat_intel_mode=ti,
                dns_proxy_enabled=props.get("dns_proxy_enabled"),
                tls_inspection_enabled=props.get("tls_inspection_enabled"),
                forced_tunneling_enabled=props.get("forced_tunneling_enabled"),
                logging_destinations=log_dests,
                iam_wildcard_principals=list(data.get("iam_wildcard_principals", [])),
            ),
        )

    def _norm_gcp(self, data: dict[str, Any], source: ConfigSource) -> NormalizedFirewallConfig:
        name = str(data.get("name") or "gcp-ngfw")
        rules: list[FirewallRule] = []
        for idx, r in enumerate(data.get("rules", []), start=1):
            rules.append(
                FirewallRule(
                    rule_id=str(r.get("priority", idx)),
                    name=str(r.get("description") or f"gcp-rule-{idx}"),
                    order=idx,
                    source_zones=["untrust" if "0.0.0.0/0" in r.get("match", {}).get("srcIpRanges", []) else "cloud"],
                    destination_zones=["cloud"],
                    source_addresses=list(r.get("match", {}).get("srcIpRanges", r.get("source", ["0.0.0.0/0"]))),
                    destination_addresses=list(r.get("match", {}).get("destIpRanges", r.get("destination", ["0.0.0.0/0"]))),
                    services=list(r.get("services", ["all"])),
                    action="allow" if str(r.get("action", "allow")).lower() == "allow" else "deny",
                    logging_enabled=bool(r.get("enableLogging")),
                )
            )
        log_dests = list(data.get("logging_destinations", []))
        return NormalizedFirewallConfig(
            asset=AssetInfo(
                asset_id=make_asset_id("GCP", name, source.raw_sha256, source.asset_id),
                vendor="Google Cloud",
                platform="Google Cloud NGFW",
                hostname=name,
                os_family="GCP",
                assessment_profile=AssessmentProfile.CLOUD_FIREWALL,
                is_cloud=True,
                is_virtual=True,
                environment=source.environment,
                criticality=source.criticality,
            ),
            zones=[SecurityZone(name="cloud", category=ZoneCategory.CLOUD)],
            rules=rules,
            logging=LoggingConfig(
                log_forwarding_enabled=bool(log_dests),
                siem_destinations=log_dests,
                siem_delivery_verified=None,
            ),
            cloud=CloudConfig(
                provider="gcp",
                firewall_name=name,
                logging_destinations=log_dests,
                tls_inspection_enabled=data.get("tls_inspection_enabled"),
                iam_wildcard_principals=list(data.get("iam_wildcard_principals", [])),
            ),
        )

    def _norm_cloudflare(self, data: dict[str, Any], source: ConfigSource) -> NormalizedFirewallConfig:
        name = str(data.get("name") or "cloudflare-gateway")
        rules: list[FirewallRule] = []
        for idx, r in enumerate(data.get("gateway_rules", data.get("rules", [])), start=1):
            act = str(r.get("action", "allow")).lower()
            rules.append(
                FirewallRule(
                    rule_id=str(r.get("id", idx)),
                    name=str(r.get("name", f"cf-rule-{idx}")),
                    order=idx,
                    source_addresses=list(r.get("source", ["any"])),
                    destination_addresses=list(r.get("destination", ["any"])),
                    services=list(r.get("services", ["any"])),
                    action="allow" if act == "allow" else "deny",
                    enabled=bool(r.get("enabled", True)),
                )
            )
        return NormalizedFirewallConfig(
            asset=AssetInfo(
                asset_id=make_asset_id("Cloudflare", name, source.raw_sha256, source.asset_id),
                vendor="Cloudflare",
                platform="Cloudflare One / Gateway",
                hostname=name,
                os_family="Cloudflare",
                assessment_profile=AssessmentProfile.CLOUD_FIREWALL,
                is_cloud=True,
                is_virtual=True,
                environment=source.environment,
                criticality=source.criticality,
            ),
            rules=rules,
            cloud=CloudConfig(
                provider="cloudflare",
                firewall_name=name,
                tls_inspection_enabled=data.get("tls_decryption_enabled"),
                logging_destinations=list(data.get("logpush_destinations", [])),
            ),
        )

    def _norm_nsx(self, data: dict[str, Any], source: ConfigSource) -> NormalizedFirewallConfig:
        name = str(data.get("name") or "vmware-nsx-dfw")
        rules: list[FirewallRule] = []
        applied_scope: list[str] = []
        for idx, r in enumerate(data.get("rules", []), start=1):
            at = list(r.get("applied_to", r.get("scope", [])))
            applied_scope.extend(at)
            rules.append(
                FirewallRule(
                    rule_id=str(r.get("id", idx)),
                    name=str(r.get("display_name", r.get("name", f"nsx-rule-{idx}"))),
                    order=idx,
                    source_addresses=list(r.get("source_groups", ["ANY"])),
                    destination_addresses=list(r.get("destination_groups", ["ANY"])),
                    services=list(r.get("services", ["ANY"])),
                    action="allow" if str(r.get("action", "ALLOW")).lower() == "allow" else "deny",
                    logging_enabled=bool(r.get("logged", False)),
                )
            )
        return NormalizedFirewallConfig(
            asset=AssetInfo(
                asset_id=make_asset_id("VMware", name, source.raw_sha256, source.asset_id),
                vendor="VMware",
                platform="NSX Distributed Firewall",
                hostname=name,
                os_family="NSX",
                assessment_profile=AssessmentProfile.CLOUD_FIREWALL,
                is_virtual=True,
                environment=source.environment,
                criticality=source.criticality,
            ),
            rules=rules,
            cloud=CloudConfig(
                provider="vmware_nsx",
                firewall_name=name,
                applied_to_scope=sorted(set(applied_scope)),
                logging_destinations=list(data.get("logging_destinations", [])),
            ),
        )
