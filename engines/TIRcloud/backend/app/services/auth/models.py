from __future__ import annotations

from datetime import UTC, datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class ProviderType(str, Enum):
    AWS = "aws"
    AZURE = "azure"
    GCP = "gcp"
    KUBERNETES = "kubernetes"


class PermissionCheckStatus(str, Enum):
    GRANTED = "GRANTED"
    DENIED = "DENIED"
    ERROR = "ERROR"


class AuthProfile(BaseModel):
    profile_id: str
    provider: ProviderType
    scope_id: str  # AWS Account ID, Azure Subscription ID, GCP Project ID, or K8s Cluster name
    display_name: str | None = None
    read_only: bool = True

    # AWS options (STS AssumeRole or default session)
    aws_role_arn: str | None = None
    aws_external_id: str | None = None
    aws_session_name: str = "TIRcloudPreflightSession"
    aws_region: str = "us-east-1"

    # Azure options (Client secret or DefaultAzureCredential chain)
    azure_tenant_id: str | None = None
    azure_client_id: str | None = None
    azure_client_secret: str | None = Field(default=None, repr=False)
    azure_region: str = "eastus"

    # GCP options (Service account impersonation or ADC)
    gcp_impersonate_service_account: str | None = None
    gcp_scopes: list[str] = Field(
        default_factory=lambda: ["https://www.googleapis.com/auth/cloud-platform"]
    )

    # Kubernetes options
    kubeconfig_path: str | None = None
    kube_context: str | None = None
    kube_namespace: str | None = None


class PermissionProbeResult(BaseModel):
    service: str
    action: str
    status: PermissionCheckStatus
    required_for_scope: bool = True
    detail: str | None = None


class PreflightReport(BaseModel):
    profile_id: str
    provider: ProviderType
    scope_id: str
    authenticated: bool
    read_only_enforced: bool
    checked_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    identity_summary: dict[str, Any] = Field(default_factory=dict)
    probes: list[PermissionProbeResult] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)

    @property
    def coverage_percentage(self) -> float:
        if not self.probes:
            return 0.0
        granted = sum(1 for p in self.probes if p.status == PermissionCheckStatus.GRANTED)
        return round((granted / len(self.probes)) * 100.0, 2)


class CloudAuthError(Exception):
    """Raised when cloud authentication or pre-flight initialization fails."""
