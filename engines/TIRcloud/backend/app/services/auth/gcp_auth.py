from __future__ import annotations

from typing import Any

import google.auth
from google.auth import impersonated_credentials
from google.api_core.exceptions import GoogleAPICallError
from google.auth.exceptions import GoogleAuthError
from google.cloud import resourcemanager_v3

from backend.app.services.auth.base import BaseCloudAuthenticator
from backend.app.services.auth.models import (
    AuthProfile,
    CloudAuthError,
    PermissionCheckStatus,
    PermissionProbeResult,
    PreflightReport,
)


class GcpAuthenticator(BaseCloudAuthenticator):
    def __init__(self, profile: AuthProfile, credentials: Any | None = None) -> None:
        super().__init__(profile)
        self._credentials = credentials

    def authenticate(self) -> Any:
        try:
            if self._credentials is not None:
                return self._credentials

            source_creds, _ = google.auth.default(scopes=self.profile.gcp_scopes)
            if self.profile.gcp_impersonate_service_account:
                return impersonated_credentials.Credentials(
                    source_credentials=source_creds,
                    target_principal=self.profile.gcp_impersonate_service_account,
                    target_scopes=self.profile.gcp_scopes,
                    lifetime=900,
                )
            return source_creds
        except GoogleAuthError as exc:
            raise CloudAuthError(f"GCP authentication failed for project {self.profile.scope_id}: {exc}") from exc

    def run_preflight(self) -> PreflightReport:
        creds = self.authenticate()
        probes: list[PermissionProbeResult] = []
        warnings: list[str] = []
        authenticated = False

        try:
            from google.auth.transport.requests import Request
            if not creds.valid:
                creds.refresh(Request())
            authenticated = bool(creds.token)
        except GoogleAuthError as exc:
            return PreflightReport(
                profile_id=self.profile.profile_id,
                provider=self.profile.provider,
                scope_id=self.profile.scope_id,
                authenticated=False,
                read_only_enforced=self.profile.read_only,
                identity_summary={"project_id": self.profile.scope_id},
                probes=[
                    PermissionProbeResult(
                        service="iam_credentials",
                        action="google.auth.refresh",
                        status=PermissionCheckStatus.DENIED,
                        detail=str(exc),
                    )
                ],
                warnings=["GCP credential token refresh failed."],
            )

        try:
            client = resourcemanager_v3.ProjectsClient(credentials=creds)
            project_name = f"projects/{self.profile.scope_id}"
            project = client.get_project(name=project_name)
            probes.append(
                PermissionProbeResult(
                    service="cloudresourcemanager",
                    action="resourcemanager.projects.get",
                    status=PermissionCheckStatus.GRANTED,
                    detail=f"state={project.state.name}",
                )
            )
        except (GoogleAPICallError, GoogleAuthError) as exc:
            probes.append(
                PermissionProbeResult(
                    service="cloudresourcemanager",
                    action="resourcemanager.projects.get",
                    status=PermissionCheckStatus.DENIED,
                    detail=str(exc),
                )
            )

        return PreflightReport(
            profile_id=self.profile.profile_id,
            provider=self.profile.provider,
            scope_id=self.profile.scope_id,
            authenticated=authenticated,
            read_only_enforced=self.profile.read_only,
            identity_summary={
                "project_id": self.profile.scope_id,
                "impersonated_sa": self.profile.gcp_impersonate_service_account,
            },
            probes=probes,
            warnings=warnings,
        )

