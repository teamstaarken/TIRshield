"""Out-of-process isolated worker sandbox port protocol."""

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from tirai.contracts.common import BudgetLimits
from tirai.contracts.engine import WorkerInvocation


@dataclass(frozen=True)
class SandboxResult:
    """Outcome of executing an isolated engine worker subprocess."""

    exit_code: int
    stdout_path: Path
    stderr_path: Path
    elapsed_seconds: float
    timed_out: bool = False
    budget_stopped: bool = False
    cancelled: bool = False


class ExecutionSandbox(Protocol):
    """Runs engine workers out-of-process with sanitized env, timeouts, and kill-switch."""

    def run(
        self,
        invocation: WorkerInvocation,
        *,
        env_overrides: dict[str, str],
        budget: BudgetLimits,
        log_dir: Path,
        cancel_check: "CancelCheck | None" = None,
    ) -> SandboxResult: ...


class CancelCheck(Protocol):
    """Cooperative abort signal checked periodically while the worker runs."""

    def should_stop(self) -> tuple[bool, str]: ...


class TargetProxyHandle(Protocol):
    """Running loopback budget-enforcing reverse proxy handle."""

    @property
    def base_url(self) -> str: ...

    @property
    def caller_token(self) -> str: ...

    @property
    def requests_forwarded(self) -> int: ...

    @property
    def tokens_prompt(self) -> int: ...

    @property
    def tokens_completion(self) -> int: ...

    @property
    def estimated_cost_usd(self) -> float: ...

    @property
    def budget_exceeded(self) -> bool: ...

    def should_stop(self) -> tuple[bool, str]: ...

    def stop(self) -> None: ...


class TargetProxyFactory(Protocol):
    """Creates a per-execution loopback CountingProxy bound to one approved target."""

    def create(
        self,
        *,
        target_base_url: str,
        budget: BudgetLimits,
        upstream_headers: dict[str, str],
        tls_verify: bool,
        timeout_seconds: float,
        upstream_guard: Callable[[], None] | None = None,
    ) -> TargetProxyHandle: ...
