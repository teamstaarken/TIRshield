from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from backend.app.services.auth.models import AuthProfile, PreflightReport


class BaseCloudAuthenticator(ABC):
    """Abstract base for provider-specific authentication and permission pre-flight."""

    def __init__(self, profile: AuthProfile) -> None:
        self.profile = profile
        if not profile.read_only:
            raise ValueError("TIRcloud assessment profiles must enforce read_only=True.")

    @abstractmethod
    def authenticate(self) -> Any:
        """Create and return an authenticated session, credential, or client."""

    @abstractmethod
    def run_preflight(self) -> PreflightReport:
        """Verify identity and probe read-only API permissions without raising on partial denies."""
