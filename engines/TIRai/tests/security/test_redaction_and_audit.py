"""Security tests for deterministic secret redaction and SHA-256 audit hash chaining."""

from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import text

from tirai.domain.enums import Role
from tirai.infrastructure.db.repositories import DatabaseUnitOfWork
from tirai.infrastructure.db.session import create_db_engine, create_session_factory
from tirai.infrastructure.security.audit import HashChainedAuditLogger
from tirai.infrastructure.security.redaction import DefaultRedactor


def test_redactor_strips_common_secret_formats() -> None:
    redactor = DefaultRedactor()
    sample = (
        "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c "
        "openai=sk-FAKE1234567890abcdefghij "
        "aws=AKIAIOSFODNN7EXAMPLE "
        "password=SuperSecretPassword123"
    )
    result = redactor.redact_text(sample)
    assert result.replacement_count >= 4
    assert "sk-FAKE1234567890abcdefghij" not in result.redacted_text
    assert "AKIAIOSFODNN7EXAMPLE" not in result.redacted_text
    assert "SuperSecretPassword123" not in result.redacted_text
    assert "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c" not in result.redacted_text

    mapped, hits = redactor.redact_mapping(
        {"api_key": "raw-should-not-persist", "note": "ok"}
    )
    assert hits == 1
    assert mapped["api_key"] == "[REDACTED:SENSITIVE_FIELD]"
    assert mapped["note"] == "ok"


def test_audit_hash_chain_detects_tampering(tmp_path: Path) -> None:
    db_url = f"sqlite:///{(tmp_path / 'audit.db').as_posix()}"
    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(cfg, "head")

    engine = create_db_engine(db_url)
    uow = DatabaseUnitOfWork(create_session_factory(engine))
    redactor = DefaultRedactor()
    audit = HashChainedAuditLogger(uow, redactor)
    user_id = uow.ensure_user("auditor", Role.LEAD_ASSESSOR, "local://auditor")

    audit.record(user_id, "engagement.created", "engagement", "e-1", {"api_key": "should-redact"})
    audit.record(user_id, "run.started", "assessment_run", "r-1", {"note": "started"})
    ok, count, detail = audit.verify_chain()
    assert ok is True
    assert count == 2
    assert detail is None

    # Confirm secret field was redacted before persisting.
    events = uow.list_audit_events()
    assert "should-redact" not in str(events[0].payload_redacted_json)

    # Simulate direct DB tampering and assert verification fails.
    with engine.begin() as conn:
        conn.execute(
            text("UPDATE audit_events SET action = 'tampered.action' WHERE seq = 1")
        )
    ok_after, _count_after, detail_after = audit.verify_chain()
    assert ok_after is False
    assert detail_after is not None
    assert "Hash mismatch" in detail_after
