"""Environment-variable SecretProvider (Phase 1 baseline; keyring/vault in Phase 2)."""

import os

from tirai.domain.exceptions import NotFoundError, TiraiError


class EnvSecretProvider:
    """Resolves env://VAR_NAME pointers without caching or logging secret values."""

    def resolve(self, provider_uri: str) -> str:
        if not provider_uri.startswith("env://"):
            raise TiraiError(f"EnvSecretProvider supports env:// URIs only, got: {provider_uri}")
        var_name = provider_uri.removeprefix("env://").strip()
        if not var_name:
            raise TiraiError("Empty environment variable name in secret URI")
        value = os.environ.get(var_name)
        if value is None:
            raise NotFoundError(
                f"Environment variable referenced by secret URI is not set: {var_name}"
            )
        return value
