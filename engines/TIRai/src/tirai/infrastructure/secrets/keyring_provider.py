"""Optional OS keyring SecretProvider for keyring://<service>/<account> URIs."""

import importlib

from tirai.domain.exceptions import NotFoundError, TiraiError


class KeyringSecretProvider:
    """Resolves credentials via the optional `keyring` library when installed."""

    def resolve(self, provider_uri: str) -> str:
        if not provider_uri.startswith("keyring://"):
            raise TiraiError(f"Expected keyring:// URI, got: {provider_uri}")
        rest = provider_uri.removeprefix("keyring://").strip()
        if "/" not in rest:
            raise TiraiError("keyring:// URI must follow keyring://<service>/<account>")
        service, account = rest.split("/", 1)
        if not service or not account:
            raise TiraiError("keyring:// service and account must be non-empty")
        try:
            keyring = importlib.import_module("keyring")
        except ImportError as exc:
            raise TiraiError(
                "OS keyring backend requires optional package 'keyring' to be installed"
            ) from exc
        value = keyring.get_password(service, account)
        if value is None:
            raise NotFoundError(f"No keyring entry found for {service!r}/{account!r}")
        return str(value)
