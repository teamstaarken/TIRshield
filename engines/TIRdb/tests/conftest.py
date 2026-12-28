"""Shared pytest fixtures for isolated storage, encrypted vault, and synthetic test environments."""

from __future__ import annotations

from pathlib import Path

import pytest

from tirdb.core.secrets import EncryptedSecretVault
from tirdb.core.storage import TIRdbStorage


@pytest.fixture()
def isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Path]:
    db_path = tmp_path / "tirdb_test.db"
    vault_dir = tmp_path / "vault"
    ev_dir = tmp_path / "evidence"
    rep_dir = tmp_path / "reports"
    monkeypatch.setenv("TIRDB_DB_PATH", str(db_path))
    monkeypatch.setenv("TIRDB_VAULT_DIR", str(vault_dir))
    monkeypatch.setenv("TIRDB_VAULT_PASSPHRASE", "test-passphrase-2026")
    return {
        "root": tmp_path,
        "db_path": db_path,
        "vault_dir": vault_dir,
        "evidence_dir": ev_dir,
        "reports_dir": rep_dir,
    }


@pytest.fixture()
def storage(isolated_env: dict[str, Path]) -> TIRdbStorage:
    return TIRdbStorage(db_path=isolated_env["db_path"])


@pytest.fixture()
def vault(isolated_env: dict[str, Path]) -> EncryptedSecretVault:
    return EncryptedSecretVault(vault_dir=isolated_env["vault_dir"], passphrase="test-passphrase-2026")
