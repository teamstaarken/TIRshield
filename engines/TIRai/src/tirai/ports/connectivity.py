"""Target connectivity & authentication probe port protocol."""

from typing import Protocol

from tirai.contracts.target import TargetSpec, ValidationResult
from tirai.domain.enums import OfflinePolicy


class ConnectivityProbe(Protocol):
    """Performs non-destructive connectivity, scope, TLS, and auth validation."""

    def validate(self, target: TargetSpec, offline_policy: OfflinePolicy) -> ValidationResult: ...
