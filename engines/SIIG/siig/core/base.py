"""Base adapter contract and shared safe HTTP utilities for SIIG collectors and enrichers."""

from __future__ import annotations

import time
from abc import ABC, abstractmethod
from typing import Any

import httpx

from siig.schemas import (
    AdapterResult,
    AdapterState,
    AdapterStatus,
    EntityType,
    Finding,
    TargetInput,
    utc_now,
)


class BaseAdapter(ABC):
    """Abstract async interface implemented by every SIIG collector and enricher."""

    name: str = "base"
    description: str = ""
    default_timeout: float = 25.0
    requires_network: bool = True
    supported_entities: tuple[EntityType, ...] = ()

    @abstractmethod
    def is_applicable(self, target: TargetInput) -> bool:
        """Return True when this collector applies to the supplied target."""

    def is_available(self) -> tuple[bool, str]:
        """Return (available, reason) describing whether this collector can run."""
        return (True, "ready")

    @abstractmethod
    async def collect(
        self,
        target: TargetInput,
        *,
        client: httpx.AsyncClient | None = None,
        timeout: float | None = None,
    ) -> AdapterResult:
        """Execute collection and return a standardized AdapterResult."""

    def make_finding(
        self,
        *,
        entity_type: EntityType,
        platform: str,
        exists: bool | None = None,
        url: str | None = None,
        metadata: dict[str, Any] | None = None,
        confidence: float = 0.0,
        data_date: Any = None,
        signals: list[str] | None = None,
        corroborated: bool = True,
        error: str | None = None,
    ) -> Finding:
        """Build a Finding pre-stamped with provenance, signals, and UTC fetch time."""
        return Finding(
            entity_type=entity_type,
            source_tool=self.name,
            platform=platform,
            exists=exists,
            url=url,
            metadata=metadata or {},
            confidence=max(0.0, min(1.0, confidence)),
            timestamp=utc_now(),
            data_date=data_date,
            signals=list(signals or []),
            corroborated=corroborated,
            error=error,
        )

    def build_result(
        self,
        findings: list[Finding],
        *,
        started_monotonic: float,
        forced_status: AdapterState | None = None,
        message: str | None = None,
    ) -> AdapterResult:
        """Wrap findings into an AdapterResult with accurate counts and state."""
        duration_ms = round((time.monotonic() - started_monotonic) * 1000.0, 2)
        positive_count = sum(1 for f in findings if f.exists is True)
        error_count = sum(1 for f in findings if f.error)

        if forced_status is not None:
            state: AdapterState = forced_status
        elif error_count > 0 and error_count == len(findings) and findings:
            state = "error"
        elif error_count > 0:
            state = "partial"
        else:
            state = "completed"

        return AdapterResult(
            adapter_name=self.name,
            status=AdapterStatus(
                name=self.name,
                description=self.description,
                status=state,
                duration_ms=duration_ms,
                findings_count=len(findings),
                positive_count=positive_count,
                error_count=error_count,
                message=message,
            ),
            findings=findings,
        )


async def safe_http_get(
    client: httpx.AsyncClient,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    timeout: float = 15.0,
    follow_redirects: bool = True,
) -> tuple[httpx.Response | None, str | None]:
    """Perform a TLS-verified GET request and return (response, error_label)."""
    try:
        response = await client.get(
            url,
            headers=headers,
            timeout=timeout,
            follow_redirects=follow_redirects,
        )
        return response, None
    except httpx.TimeoutException:
        return None, f"timeout ({timeout:.1f}s)"
    except httpx.HTTPStatusError as exc:
        return None, f"http_error ({exc.response.status_code})"
    except httpx.RequestError as exc:
        return None, f"network_error ({exc.__class__.__name__})"
