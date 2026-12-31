"""APISecurityBridge port — reuse existing TIRweb/TIRapi tooling without duplicating HTTP stacks."""

from typing import Protocol, runtime_checkable

from tirai.contracts.assessments import APISecurityBridgeRequest, APISecurityBridgeResult


@runtime_checkable
class APISecurityBridge(Protocol):
    """Port implemented by a TIRweb/TIRapi integration adapter or TIRai's local stub bridge."""

    @property
    def bridge_id(self) -> str:
        """Stable identifier of the bridge implementation (e.g. 'tirweb_api', 'local_stub')."""
        ...

    def probe_available(self) -> tuple[bool, str]:
        """Return (available, detail) indicating whether the external/stub bridge can execute."""
        ...

    def run_api_checks(self, request: APISecurityBridgeRequest) -> APISecurityBridgeResult:
        """Execute bounded, authorized AI-API security checks and return structured outcomes."""
        ...
