from __future__ import annotations

from types import SimpleNamespace

from backend.app.services.auth.models import (
    AuthProfile,
    PermissionCheckStatus,
    PermissionProbeResult,
    PreflightReport,
    ProviderType,
)
from backend.app.services.discovery.collector import AzureResourceCollector, GcpResourceCollector


def test_extended_azure_collector_keyvault_and_defender() -> None:
    profile = AuthProfile(profile_id="az-ext-01", provider=ProviderType.AZURE, scope_id="sub-ext-01")
    preflight = PreflightReport(
        profile_id=profile.profile_id,
        provider=ProviderType.AZURE,
        scope_id=profile.scope_id,
        authenticated=True,
        read_only_enforced=True,
        probes=[
            PermissionProbeResult(service="keyvault", action="Microsoft.KeyVault/vaults/read", status=PermissionCheckStatus.GRANTED),
            PermissionProbeResult(service="security", action="Microsoft.Security/pricings/read", status=PermissionCheckStatus.GRANTED),
        ],
    )

    fake_vault = SimpleNamespace(
        id="/subscriptions/sub-ext-01/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/kv1",
        name="kv1",
        location="eastus",
        properties=SimpleNamespace(enable_soft_delete=True, enable_purge_protection=False),
    )
    fake_pricing = SimpleNamespace(
        id="/subscriptions/sub-ext-01/providers/Microsoft.Security/pricings/KeyVaults",
        name="KeyVaults",
        pricing_tier="Free",
    )

    collector = AzureResourceCollector(
        profile,
        storage_client=SimpleNamespace(storage_accounts=SimpleNamespace(list=lambda: [])),
        network_client=SimpleNamespace(network_security_groups=SimpleNamespace(list_all=lambda: [])),
        keyvault_client=SimpleNamespace(vaults=SimpleNamespace(list_by_subscription=lambda: [fake_vault])),
        security_client=SimpleNamespace(pricings=SimpleNamespace(list=lambda: [fake_pricing])),
    )
    result = collector.collect(session_or_client=None, preflight=preflight)
    types = {r.resource_type for r in result.resources}
    assert "azure_key_vault" in types
    assert "azure_defender_plan" in types


def test_extended_gcp_collector_sa_keys_and_audit_config() -> None:
    profile = AuthProfile(profile_id="gcp-ext-01", provider=ProviderType.GCP, scope_id="proj-ext-01")
    preflight = PreflightReport(
        profile_id=profile.profile_id,
        provider=ProviderType.GCP,
        scope_id=profile.scope_id,
        authenticated=True,
        read_only_enforced=True,
        probes=[
            PermissionProbeResult(service="iam", action="iam.serviceAccountKeys.list", status=PermissionCheckStatus.GRANTED),
        ],
    )

    fake_sa = SimpleNamespace(name="projects/proj-ext-01/serviceAccounts/app@proj-ext-01.iam.gserviceaccount.com")
    fake_key = SimpleNamespace(name="projects/proj-ext-01/serviceAccounts/app@proj-ext-01.iam.gserviceaccount.com/keys/k1", key_type="USER_MANAGED", age_days=120)
    fake_iam_client = SimpleNamespace(
        list_service_accounts=lambda name: [fake_sa],
        list_service_account_keys=lambda name: [fake_key],
    )
    fake_policy = SimpleNamespace(
        audit_configs=[
            SimpleNamespace(audit_log_configs=[SimpleNamespace(log_type="DATA_READ")])
        ]
    )
    fake_crm_client = SimpleNamespace(get_iam_policy=lambda resource: fake_policy)

    collector = GcpResourceCollector(
        profile,
        storage_client=SimpleNamespace(list_buckets=lambda project=None: []),
        firewall_client=SimpleNamespace(list=lambda project=None: []),
        iam_admin_client=fake_iam_client,
        crm_client=fake_crm_client,
    )
    result = collector.collect(session_or_client=None, preflight=preflight)
    types = {r.resource_type for r in result.resources}
    assert "gcp_service_account_key" in types
    assert "gcp_audit_config" in types
