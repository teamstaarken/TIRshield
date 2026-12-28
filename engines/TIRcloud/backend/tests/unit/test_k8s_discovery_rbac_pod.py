from __future__ import annotations

from types import SimpleNamespace

from backend.app.services.auth.models import (
    AuthProfile,
    PermissionCheckStatus,
    PermissionProbeResult,
    PreflightReport,
    ProviderType,
)
from backend.app.services.discovery.collector import KubernetesResourceCollector


def test_kubernetes_collector_pod_secrets_and_rbac_bindings() -> None:
    profile = AuthProfile(profile_id="k8s-01", provider=ProviderType.KUBERNETES, scope_id="eks-prod")
    preflight = PreflightReport(
        profile_id=profile.profile_id,
        provider=ProviderType.KUBERNETES,
        scope_id=profile.scope_id,
        authenticated=True,
        read_only_enforced=True,
        probes=[
            PermissionProbeResult(service="core", action="pods.list", status=PermissionCheckStatus.GRANTED),
            PermissionProbeResult(service="rbac", action="clusterrolebindings.list", status=PermissionCheckStatus.GRANTED),
        ],
    )

    fake_pod = SimpleNamespace(
        metadata=SimpleNamespace(namespace="payments", name="worker-1"),
        spec=SimpleNamespace(
            host_network=False,
            host_pid=False,
            host_ipc=False,
            automount_service_account_token=True,
            security_context=SimpleNamespace(run_as_non_root=False, run_as_user=0),
            volumes=[],
            containers=[
                SimpleNamespace(
                    security_context=SimpleNamespace(
                        privileged=False,
                        allow_privilege_escalation=True,
                        capabilities=SimpleNamespace(add=["CAP_NET_RAW"]),
                    ),
                    env=[
                        SimpleNamespace(
                            name="DB_PASS",
                            value_from=SimpleNamespace(secret_key_ref=SimpleNamespace(name="db-creds")),
                        )
                    ],
                    env_from=[],
                )
            ],
        ),
    )
    fake_core_api = SimpleNamespace(list_pod_for_all_namespaces=lambda: SimpleNamespace(items=[fake_pod]))

    fake_crb = SimpleNamespace(
        metadata=SimpleNamespace(name="admin-binding"),
        role_ref=SimpleNamespace(name="cluster-admin"),
        subjects=[SimpleNamespace(kind="ServiceAccount", name="deployer")],
    )
    fake_rbac_api = SimpleNamespace(list_cluster_role_binding=lambda: SimpleNamespace(items=[fake_crb]))

    collector = KubernetesResourceCollector(profile, core_api=fake_core_api, rbac_api=fake_rbac_api)
    result = collector.collect(session_or_client=None, preflight=preflight)

    by_type = {r.resource_type: r for r in result.resources}
    assert "k8s_pod" in by_type
    assert "db-creds" in by_type["k8s_pod"].attributes["secret_env_refs"]
    assert by_type["k8s_pod"].attributes["automount_service_account_token"] is True
    assert "k8s_role_binding" in by_type
    assert by_type["k8s_role_binding"].attributes["role_name"] == "cluster-admin"
