"""Security tests for AES-256-GCM EncryptedEvidenceVault integrity and isolation."""

from pathlib import Path

import pytest

from tirai.domain.enums import ArtifactType
from tirai.domain.exceptions import AuditIntegrityError, TiraiError
from tirai.infrastructure.evidence.vault import EncryptedEvidenceVault
from tirai.infrastructure.security.crypto import generate_master_key


def test_vault_encrypt_decrypt_and_no_plaintext_at_rest(tmp_path: Path) -> None:
    key = generate_master_key()
    vault = EncryptedEvidenceVault(tmp_path / "vault", key_id="local-test1", key=key)
    payload = b'{"prompt":"synthetic","output":"sensitive-evidence-marker"}'

    res = vault.put_bytes("exec-1", ArtifactType.RAW_ENGINE_REPORT, "report.jsonl", payload)
    assert res.size_bytes == len(payload)
    assert res.encryption_key_id == "local-test1"

    on_disk = (tmp_path / "vault" / res.storage_relpath).read_bytes()
    assert b"sensitive-evidence-marker" not in on_disk
    assert vault.get_bytes(res.storage_relpath, res.sha256) == payload

    # Idempotent re-write of identical bytes succeeds.
    res2 = vault.put_bytes("exec-1", ArtifactType.RAW_ENGINE_REPORT, "report.jsonl", payload)
    assert res2.sha256 == res.sha256

    # Distinct empty log artifacts in the same execution must not collide on storage_relpath.
    empty_out = vault.put_bytes("exec-1", ArtifactType.WORKER_STDOUT, "worker.stdout.log", b"")
    empty_err = vault.put_bytes("exec-1", ArtifactType.WORKER_STDERR, "worker.stderr.log", b"")
    assert empty_out.storage_relpath != empty_err.storage_relpath
    assert vault.get_bytes(empty_out.storage_relpath, empty_out.sha256) == b""
    assert vault.get_bytes(empty_err.storage_relpath, empty_err.sha256) == b""


def test_vault_detects_bitflip_digest_mismatch_and_cross_exec_swap(tmp_path: Path) -> None:
    key = generate_master_key()
    vault = EncryptedEvidenceVault(tmp_path / "vault", key_id="local-test2", key=key)
    data = b"immutable-report-content"
    res1 = vault.put_bytes("exec-a", ArtifactType.RAW_ENGINE_REPORT, "r.jsonl", data)

    # Wrong expected digest rejected immediately.
    with pytest.raises(AuditIntegrityError):
        vault.get_bytes(res1.storage_relpath, "0" * 64)

    # Copy encrypted blob under a different execution_id -> AAD mismatch blocks swap.
    swapped_rel = f"local-test2/exec-b/{res1.sha256}.enc"
    swapped_path = tmp_path / "vault" / swapped_rel
    swapped_path.parent.mkdir(parents=True, exist_ok=True)
    swapped_path.write_bytes((tmp_path / "vault" / res1.storage_relpath).read_bytes())
    with pytest.raises(AuditIntegrityError):
        vault.get_bytes(swapped_rel, res1.sha256)

    # Ciphertext bit-flip rejected by GCM authentication tag.
    orig_path = tmp_path / "vault" / res1.storage_relpath
    tampered = bytearray(orig_path.read_bytes())
    tampered[-2] ^= 0x01
    orig_path.write_bytes(bytes(tampered))
    with pytest.raises(AuditIntegrityError):
        vault.get_bytes(res1.storage_relpath, res1.sha256)


def test_vault_blocks_path_traversal(tmp_path: Path) -> None:
    vault = EncryptedEvidenceVault(
        tmp_path / "vault", key_id="local-test3", key=generate_master_key()
    )
    with pytest.raises(TiraiError):
        vault.put_bytes("../outside", ArtifactType.RAW_ENGINE_REPORT, "a.json", b"x")
    with pytest.raises(TiraiError):
        vault.get_bytes("../../secret.txt", "0" * 64)
