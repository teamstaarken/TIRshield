# TIRinfra — Plugin, Protocol & Baseline Development Guide

## 1. Adding a Declarative Device Profile Plugin

Drop a new `.yaml` file into `src/tirinfra/data/profiles/` matching `DeviceProfilePlugin`:

```yaml
profile_id: aruba_wireless
name: Aruba Wireless Controller / AP
vendor: Aruba / HPE
categories: [wireless_ap]
passive_only: false
safety_restrictions:
  - Read-only metadata inspection only
applicable_protocols: [https, ssh, snmp, tls]
version: "1.0.0"
checks:
  - check_id: PROF-ARUBA-MGMT
    title: "Aruba Controller Management Interface Exposed"
    severity: high
    description: "Controller admin interface lacks VLAN isolation."
    business_impact: "Unauthorized wireless configuration takeover."
    remediation: "Restrict management UI to admin VLAN and enable MFA."
    match_config_false: [mgmt_plane_restricted]
    compliance:
      cis: ["CIS-12.2"]
      nist_800_53: ["SC-7", "AC-17"]
```

No Python code edits are required — `PluginCatalog` auto-loads all YAML profiles.

## 2. Adding a Custom Protocol Adapter (M8)

Register a new read-only `ProtocolAdapter` against `GLOBAL_PROTOCOL_REGISTRY`:

```python
from tirinfra.protocols.registry import GLOBAL_PROTOCOL_REGISTRY, ProtocolAdapter

def evaluate_bacnet_passive(asset, svc):
    # Strictly read-only metadata evaluation; never send active OT writes
    return []

GLOBAL_PROTOCOL_REGISTRY.register(
    ProtocolAdapter(
        adapter_id="bacnet_passive",
        protocol_name="BACnet",
        ports=frozenset({47808}),
        service_names=frozenset({"bacnet"}),
        safety_note="Strict passive metadata only",
        evaluator=evaluate_bacnet_passive,
    )
)
```

## 3. Adding a Custom Hardening Baseline Pack (M12)

Add a YAML file to `src/tirinfra/data/baselines/` using supported `check_type` rules:
- `forbid_port` (`ports: [...]`)
- `forbid_tls_versions` (`versions: [...]`)
- `require_config_true` (`key: ...`, optional `categories: [...]`)
- `forbid_zone_for_categories` (`zones: [...]`, `categories: [...]`)
- `require_vlan_assigned` (`categories: [...]`)

## 4. Packaging an Ed25519-Signed Offline Intel Bundle

Use `tirinfra.intel.store.create_signed_bundle(source_dir, output_zip, private_key_bytes, package_id, version)` with a directory containing `cves.json`, `eol.json`, and `signatures.json`.
