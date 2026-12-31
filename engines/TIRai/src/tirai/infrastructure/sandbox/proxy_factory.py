"""Factory wrapper adapting CountingProxy to the TargetProxyFactory port."""

from collections.abc import Callable

from tirai.contracts.common import BudgetLimits
from tirai.infrastructure.sandbox.counting_proxy import CountingProxy


class CountingProxyFactory:
    """Creates and starts loopback CountingProxy instances bound to approved targets."""

    def create(
        self,
        *,
        target_base_url: str,
        budget: BudgetLimits,
        upstream_headers: dict[str, str],
        tls_verify: bool,
        timeout_seconds: float,
        upstream_guard: Callable[[], None] | None = None,
    ) -> CountingProxy:
        proxy = CountingProxy(
            target_base_url=target_base_url,
            budget=budget,
            upstream_headers=upstream_headers,
            tls_verify=tls_verify,
            timeout_seconds=timeout_seconds,
            upstream_guard=upstream_guard,
        )
        return proxy.start()
