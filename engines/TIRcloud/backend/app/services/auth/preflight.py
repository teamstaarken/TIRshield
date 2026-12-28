from __future__ import annotations

from backend.app.core.scope import validate_live_profile
from backend.app.services.auth.aws_auth import AwsAuthenticator
from backend.app.services.auth.azure_auth import AzureAuthenticator
from backend.app.services.auth.base import BaseCloudAuthenticator
from backend.app.services.auth.gcp_auth import GcpAuthenticator
from backend.app.services.auth.k8s_auth import KubernetesAuthenticator
from backend.app.services.auth.models import AuthProfile, PreflightReport, ProviderType


def get_authenticator(profile: AuthProfile) -> BaseCloudAuthenticator:
    validate_live_profile(profile)
    mapping: dict[ProviderType, type[BaseCloudAuthenticator]] = {
        ProviderType.AWS: AwsAuthenticator,
        ProviderType.AZURE: AzureAuthenticator,
        ProviderType.GCP: GcpAuthenticator,
        ProviderType.KUBERNETES: KubernetesAuthenticator,
    }
    auth_cls = mapping[profile.provider]
    return auth_cls(profile)


def run_preflight_check(profile: AuthProfile) -> PreflightReport:
    authenticator = get_authenticator(profile)
    return authenticator.run_preflight()
