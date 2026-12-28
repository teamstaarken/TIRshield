from __future__ import annotations

from typing import Any

from kubernetes import client, config
from kubernetes.client.exceptions import ApiException

from backend.app.services.auth.base import BaseCloudAuthenticator
from backend.app.services.auth.models import (
    AuthProfile,
    CloudAuthError,
    PermissionCheckStatus,
    PermissionProbeResult,
    PreflightReport,
)


class KubernetesAuthenticator(BaseCloudAuthenticator):
    def __init__(self, profile: AuthProfile, api_client: Any | None = None) -> None:
        super().__init__(profile)
        self._api_client = api_client

    def authenticate(self) -> client.ApiClient:
        try:
            if self._api_client is not None:
                return self._api_client
            if self.profile.kubeconfig_path:
                config.load_kube_config(
                    config_file=self.profile.kubeconfig_path,
                    context=self.profile.kube_context,
                )
            else:
                config.load_kube_config(context=self.profile.kube_context)
            return client.ApiClient()
        except Exception as exc:
            raise CloudAuthError(f"Kubernetes authentication failed for cluster {self.profile.scope_id}: {exc}") from exc

    def run_preflight(self) -> PreflightReport:
        api_client = self.authenticate()
        core_api = client.CoreV1Api(api_client)
        rbac_api = client.RbacAuthorizationV1Api(api_client)
        probes: list[PermissionProbeResult] = []
        warnings: list[str] = []

        # 1. Cluster version / connectivity check
        try:
            version_api = client.VersionApi(api_client)
            info = version_api.get_code()
            identity_summary = {
                "cluster": self.profile.scope_id,
                "git_version": getattr(info, "git_version", None),
                "platform": getattr(info, "platform", None),
            }
            authenticated = True
        except ApiException as exc:
            return PreflightReport(
                profile_id=self.profile.profile_id,
                provider=self.profile.provider,
                scope_id=self.profile.scope_id,
                authenticated=False,
                read_only_enforced=self.profile.read_only,
                probes=[
                    PermissionProbeResult(
                        service="kubernetes_api",
                        action="version.get_code",
                        status=PermissionCheckStatus.DENIED if exc.status in {401, 403} else PermissionCheckStatus.ERROR,
                        detail=f"HTTP {exc.status}: {exc.reason}",
                    )
                ],
                warnings=["Unable to reach or authenticate against Kubernetes API server."],
            )

        # 2. Read-only RBAC and workload posture probes
        k8s_checks: list[tuple[str, str, Any]] = [
            ("core", "pods:list", lambda: core_api.list_pod_for_all_namespaces(limit=1)),
            ("core", "namespaces:list", lambda: core_api.list_namespace(limit=1)),
            ("rbac", "roles:list", lambda: rbac_api.list_role_for_all_namespaces(limit=1)),
            ("rbac", "clusterroles:list", lambda: rbac_api.list_cluster_role(limit=1)),
        ]

        for service, action, fn in k8s_checks:
            try:
                fn()
                probes.append(
                    PermissionProbeResult(
                        service=service,
                        action=action,
                        status=PermissionCheckStatus.GRANTED,
                    )
                )
            except ApiException as exc:
                status = (
                    PermissionCheckStatus.DENIED
                    if exc.status in {401, 403}
                    else PermissionCheckStatus.ERROR
                )
                probes.append(
                    PermissionProbeResult(
                        service=service,
                        action=action,
                        status=status,
                        detail=f"HTTP {exc.status}: {exc.reason}",
                    )
                )

        if any(p.status != PermissionCheckStatus.GRANTED for p in probes):
            warnings.append("Some Kubernetes read-only resources are restricted; affected checks will be marked NOT_ASSESSED.")

        return PreflightReport(
            profile_id=self.profile.profile_id,
            provider=self.profile.provider,
            scope_id=self.profile.scope_id,
            authenticated=authenticated,
            read_only_enforced=self.profile.read_only,
            identity_summary=identity_summary,
            probes=probes,
            warnings=warnings,
        )
