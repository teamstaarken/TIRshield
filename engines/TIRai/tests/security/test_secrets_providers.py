"""Security tests for env://, encrypted vault://, keyring://, and composite secret providers."""

from pathlib import Path

import pytest

from tirai.domain.exceptions import AuditIntegrityError, NotFoundError, TiraiError
from tirai.infrastructure.secrets.composite import CompositeSecretProvider
from tirai.infrastructure.secrets.env_provider import EnvSecretProvider
from tirai.infrastructure.secrets.keyring_provider import KeyringSecretProvider
from tirai.infrastructure.secrets.vault_provider import EncryptedLocalSecretStore
from tirai.infrastructure.security.crypto import generate_master_key


def test_encrypted_local_secret_store_roundtrip_and_tamper(tmp_path: Path) -> None:
    key = generate_master_key()
    store = EncryptedLocalSecretStore(tmp_path / "secrets", key)
    uri = store.set_secret("target-alpha", "super-secret-token-value")
    assert uri == "vault://target-alpha"
    assert store.resolve(uri) == "super-secret-token-value"

    # Confirm plaintext never appears on disk.
    files = list((tmp_path / "secrets").glob("*.sec"))
    assert len(files) == 1
    assert b"super-secret-token-value" not in files[0].read_bytes()

    # Wrong key must fail authenticated decryption.
    wrong_store = EncryptedLocalSecretStore(tmp_path / "secrets", generate_master_key())
    with pytest.raises(AuditIntegrityError):
        wrong_store.resolve(uri)

    # Bit-flip tampering must fail authenticated decryption.
    raw = bytearray(files[0].read_bytes())
    raw[-1] ^= 0xFF
    files[0].write_bytes(bytes(raw))
    with pytest.raises(AuditIntegrityError):
        store.resolve(uri)


def test_vault_rejects_traversal_aliases_and_missing_entries(tmp_path: Path) -> None:
    store = EncryptedLocalSecretStore(tmp_path / "secrets", generate_master_key())
    with pytest.raises(TiraiError):
        store.set_secret("../escape", "x")
    with pytest.raises(NotFoundError):
        store.resolve("vault://nonexistent")


def test_composite_provider_routes_schemes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TIRAI_TEST_SECRET", "env-val-123")
    vault = EncryptedLocalSecretStore(tmp_path / "secrets", generate_master_key())
    vault.set_secret("k1", "vault-val-456")
    composite = CompositeSecretProvider(
        {"env": EnvSecretProvider(), "vault": vault, "keyring": KeyringSecretProvider()}
    )
    assert composite.resolve("env://TIRAI_TEST_SECRET") == "env-val-123"
    assert composite.resolve("vault://k1") == "vault-val-456"
    with pytest.raises(TiraiError):
        composite.resolve("unknown://foo")
