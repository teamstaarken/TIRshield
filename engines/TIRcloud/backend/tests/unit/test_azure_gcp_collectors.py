from __future__ import annotations

from types import SimpleNamespace

from backend.app.services.auth.models import (
    AuthProfile,
    PermissionCheckStatus,
    PermissionProbeResult,
    PreflightReport,
    ProviderType,
)
from backend.app.services.discovery.collector import (
    AzureResourceCollector,
    GcpResourceCollector,
    get_collector,
)


def test_azure_collector_normalizes_storage_and_nsg() -> None:
    profile = AuthProfile(
        profile_id="az-sub-01",
        provider=ProviderType.AZURE,
        scope_id="sub-1234-5678",
    )
    preflight = PreflightReport(
        profile_id=profile.profile_id,
        provider=ProviderType.AZURE,
        scope_id=profile.scope_id,
        authenticated=True,
        read_only_enforced=True,
        probes=[
            PermissionProbeResult(
                service="resources",
                action="Microsoft.Resources/subscriptions/resourcegroups/read",
                status=PermissionCheckStatus.GRANTED,
            ),
            PermissionProbeResult(
                service="network",
                action="Microsoft.Network/networkSecurityGroups/read",
                status=PermissionCheckStatus.GRANTED,
            ),
        ],
    )

    fake_acct = SimpleNamespace(
        id="/subscriptions/sub-1234-5678/resourceGroups/rg-prod/providers/Microsoft.Storage/storageAccounts/stprod01",
        name="stprod01",
        location="eastus",
        allow_blob_public_access=True,
    )
    fake_rule = SimpleNamespace(
        direction="Inbound",
        access="Allow",
        protocol="Tcp",
        source_address_prefix="0.0.0.0/0",
        source_address_prefixes=[],
        destination_port_range="3389",
    )
    fake_nsg = SimpleNamespace(
        id="/subscriptions/sub-1234-5678/resourceGroups/rg-prod/providers/Microsoft.Network/networkSecurityGroups/nsg-rdp",
        name="nsg-rdp",
        location="eastus",
        security_rules=[fake_rule],
    )

    fake_storage = SimpleNamespace(
        storage_accounts=SimpleNamespace(list=lambda: [fake_acct])
    )
    fake_network = SimpleNamespace(
        network_security_groups=SimpleNamespace(list_all=lambda: [fake_nsg])
    )

    collector = get_collector(profile)
    assert isinstance(collector, AzureResourceCollector)

    direct_collector = AzureResourceCollector(
        profile,
        storage_client=fake_storage,
        network_client=fake_network,
    )
    res = direct_collector.collect(session_or_client=None, preflight=preflight)
    assert len(res.resources) == 2
    assert res.resources[0].resource_type == "blob_container"
    assert res.resources[0].attributes["public_access"] is True
    assert res.resources[1].resource_type == "nsg"
    assert res.resources[1].attributes["ingress_rules"][0]["to_port"] == 3389


def test_gcp_collector_normalizes_bucket_and_firewall() -> None:
    profile = AuthProfile(
        profile_id="gcp-proj-01",
        provider=ProviderType.GCP,
        scope_id="staarken-gcp-prod",
    )
    preflight = PreflightReport(
        profile_id=profile.profile_id,
        provider=ProviderType.GCP,
        scope_id=profile.scope_id,
        authenticated=True,
        read_only_enforced=True,
        probes=[
            PermissionProbeResult(
                service="cloudresourcemanager",
                action="resourcemanager.projects.get",
                status=PermissionCheckStatus.GRANTED,
            ),
            PermissionProbeResult(
                service="storage",
                action="storage.buckets.list",
                status=PermissionCheckStatus.GRANTED,
            ),
        ],
    )

    fake_policy = SimpleNamespace(
        bindings=[{"role": "roles/storage.objectViewer", "members": ["allUsers"]}]
    )
    fake_bucket = SimpleNamespace(
        name="staarken-public-archive",
        location="US",
        iam_configuration=SimpleNamespace(uniform_bucket_level_access_enabled=True),
        get_iam_policy=lambda requested_policy_version=3: fake_policy,
    )
    fake_fw = SimpleNamespace(
        name="allow-ssh-world",
        direction="INGRESS",
        network="global/networks/default",
        disabled=False,
        source_ranges=["0.0.0.0/0"],
        allowed=[SimpleNamespace(ip_protocol="tcp", ports=["22"])],
    )

    fake_gcs = SimpleNamespace(list_buckets=lambda project=None: [fake_bucket])
    fake_fw_client = SimpleNamespace(list=lambda project=None: [fake_fw])

    collector = get_collector(profile)
    assert isinstance(collector, GcpResourceCollector)

    gcp_collector = GcpResourceCollector(
        profile,
        storage_client=fake_gcs,
        firewall_client=fake_fw_client,
    )
    result = gcp_collector.collect(session_or_client=None, preflight=preflight)
    assert len(result.resources) == 2
    assert result.resources[0].resource_type == "gcs_bucket"
    assert result.resources[0].attributes["public_access"] is True
    assert result.resources[1].resource_type == "firewall_rule"
    assert result.resources[1].attributes["ingress_rules"][0]["to_port"] == 22
