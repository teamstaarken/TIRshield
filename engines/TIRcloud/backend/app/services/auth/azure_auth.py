from __future__ import annotations

from typing import Any

from azure.core.exceptions import (
    AzureError,
    ClientAuthenticationError,
    HttpResponseError,
)
from azure.identity import ClientSecretCredential, DefaultAzureCredential

try:
    from azure.mgmt.resource.resources import ResourceManagementClient
except ImportError:
    from azure.mgmt.resource import ResourceManagementClient

from backend.app.services.auth.base import BaseCloudAuthenticator
from backend.app.services.auth.models import (
    AuthProfile,
    CloudAuthError,
    PermissionCheckStatus,
    PermissionProbeResult,
    PreflightReport,
)


class AzureAuthenticator(BaseCloudAuthenticator):
    def __init__(self, profile: AuthProfile, credential: Any | None = None) -> None:
        super().__init__(profile)
        self._credential = credential

    def authenticate(self) -> Any:
        try:
            if self._credential is not None:
                return self._credential
            if self.profile.azure_tenant_id and self.profile.azure_client_id and self.profile.azure_client_secret:
                return ClientSecretCredential(
                    tenant_id=self.profile.azure_tenant_id,
                    client_id=self.profile.azure_client_id,
                    client_secret=self.profile.azure_client_secret,
                )
            return DefaultAzureCredential()
        except (ClientAuthenticationError, AzureError) as exc:
            raise CloudAuthError(f"Azure authentication failed for subscription {self.profile.scope_id}: {exc}") from exc

    def run_preflight(self) -> PreflightReport:
        credential = self.authenticate()
        probes: list[PermissionProbeResult] = []
        warnings: list[str] = []
        authenticated = False

        try:
            token = credential.get_token("https://management.azure.com/.default")
            authenticated = bool(token and token.token)
        except (ClientAuthenticationError, AzureError) as exc:
            return PreflightReport(
                profile_id=self.profile.profile_id,
                provider=self.profile.provider,
                scope_id=self.profile.scope_id,
                authenticated=False,
                read_only_enforced=self.profile.read_only,
                identity_summary={"subscription_id": self.profile.scope_id},
                probes=[
                    PermissionProbeResult(
                        service="entra_id",
                        action="management.azure.com/get_token",
                        status=PermissionCheckStatus.DENIED,
                        detail=str(exc),
                    )
                ],
                warnings=["Failed to acquire Azure Resource Manager token."],
            )

        try:
            rm_client = ResourceManagementClient(credential, self.profile.scope_id)
            list(rm_client.resource_groups.list(top=1))
            probes.append(
                PermissionProbeResult(
                    service="resources",
                    action="Microsoft.Resources/subscriptions/resourcegroups/read",
                    status=PermissionCheckStatus.GRANTED,
                )
            )
        except HttpResponseError as exc:
            status = PermissionCheckStatus.DENIED if exc.status_code in {401, 403} else PermissionCheckStatus.ERROR
            probes.append(
                PermissionProbeResult(
                    service="resources",
                    action="Microsoft.Resources/subscriptions/resourcegroups/read",
                    status=status,
                    detail=f"HTTP {exc.status_code}: {exc.message}",
                )
            )
        except AzureError as exc:
            probes.append(
                PermissionProbeResult(
                    service="resources",
                    action="Microsoft.Resources/subscriptions/resourcegroups/read",
                    status=PermissionCheckStatus.ERROR,
                    detail=str(exc),
                )
            )

        if any(p.status != PermissionCheckStatus.GRANTED for p in probes):
            warnings.append("Azure subscription permission probe was not fully granted; scope coverage may be partial.")

        return PreflightReport(
            profile_id=self.profile.profile_id,
            provider=self.profile.provider,
            scope_id=self.profile.scope_id,
            authenticated=authenticated,
            read_only_enforced=self.profile.read_only,
            identity_summary={"subscription_id": self.profile.scope_id},
            probes=probes,
            warnings=warnings,
        )
