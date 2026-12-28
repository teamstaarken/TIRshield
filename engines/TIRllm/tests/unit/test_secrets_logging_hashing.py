"""Unit tests for SecretStore redaction, canonical hashing, and structured logging."""

from __future__ import annotations

import json
import logging

from tirllm.core.hashing import canonical_json, sha256_obj, verify_digest
from tirllm.core.logging import _JsonFormatter
from tirllm.core.secrets import REDACTED, SecretStore, redact_headers


def test_secret_store_redaction_and_env(monkeypatch) -> None:
    monkeypatch.setenv("TIRLLM_TEST_ENV_KEY", "env-secret-value-999")
    store = SecretStore({"custom_ref": "super-secret-token-123"})
    assert store.get("env:TIRLLM_TEST_ENV_KEY") == "env-secret-value-999"
    assert store.require("custom_ref") == "super-secret-token-123"

    raw = "key=super-secret-token-123 and sk-1234567890abcdef12345678"
    cleaned = store.redact_text(raw)
    assert "super-secret-token-123" not in cleaned
    assert "sk-1234567890abcdef12345678" not in cleaned
    assert REDACTED in cleaned

    nested = store.redact_mapping({"Authorization": "Bearer abcdefghijkl", "nested": {"api_key": "xyz"}})
    assert nested["Authorization"] == REDACTED
    assert nested["nested"]["api_key"] == REDACTED  # type: ignore[index]

    hdrs = redact_headers({"Authorization": "Bearer secret", "X-Safe": "ok"})
    assert hdrs["Authorization"] == REDACTED
    assert hdrs["X-Safe"] == "ok"


def test_canonical_hashing() -> None:
    a = {"b": 1, "a": 2}
    b = {"a": 2, "b": 1}
    assert canonical_json(a) == canonical_json(b)
    digest = sha256_obj(a)
    assert verify_digest(b, digest) is True
    assert verify_digest({"a": 3, "b": 1}, digest) is False


def test_json_logger_redacts_secrets() -> None:
    formatter = _JsonFormatter()
    record = logging.LogRecord(
        name="tirllm",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Using key sk-ABCDEFGHIJKLMNOPQRSTUVWX",
        args=(),
        exc_info=None,
    )
    record.event = "test_evt"
    record.fields = {"token": "Bearer verysecrettokenvalue123"}
    parsed = json.loads(formatter.format(record))
    assert "sk-ABCDEFGHIJKLMNOPQRSTUVWX" not in parsed["message"]
    assert "verysecrettokenvalue123" not in parsed["fields"]["token"]
