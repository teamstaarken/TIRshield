"""Composite SecretProvider dispatching env://, vault://, and keyring:// URIs."""

from tirai.domain.exceptions import TiraiError
from tirai.ports.security import SecretProvider


class CompositeSecretProvider:
    """Routes secret URI lookups to registered backend providers by scheme prefix."""

    def __init__(self, providers: dict[str, SecretProvider]) -> None:
        self._providers = dict(providers)

    def resolve(self, provider_uri: str) -> str:
        for scheme, provider in self._providers.items():
            prefix = f"{scheme}://"
            if provider_uri.startswith(prefix):
                return provider.resolve(provider_uri)
        raise TiraiError(
            f"No secret provider registered for URI scheme in {provider_uri!r}. "
            f"Registered: {sorted(self._providers)}"
        )
