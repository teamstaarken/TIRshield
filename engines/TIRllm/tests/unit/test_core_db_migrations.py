"""Unit tests for SQLite migrations, repository CRUD, and evidence tamper detection."""

from __future__ import annotations

import json
from pathlib import Path

from tirllm.core.hashing import sha256_obj
from tirllm.core.models import (
    AssessmentMode,
    AssessmentProfile,
    AssessmentRun,
    AuditEntry,
    Engagement,
    EvidenceRecord,
    TargetConfig,
)
from tirllm.db.migrations import (
    MIGRATIONS,
    apply_migrations,
    connect_sqlite,
    current_schema_version,
)
from tirllm.db.repository import TIRllmRepository


def test_migrations_idempotent(tmp_path: Path) -> None:
    conn = connect_sqlite(tmp_path / "mig.db")
    try:
        assert current_schema_version(conn) == 0
        applied = apply_migrations(conn)
        assert applied == [m[0] for m in MIGRATIONS]
        assert current_schema_version(conn) == MIGRATIONS[-1][0]
        assert apply_migrations(conn) == []
    finally:
        conn.close()


def test_repository_and_tamper_detection(tmp_repo: TIRllmRepository) -> None:
    eng = Engagement(
        engagement_id="ENG-DB-1",
        client_name="Client A",
        title="DB Test",
        authorization_ref="AUTH-1",
        target=TargetConfig(name="t1"),
    )
    tmp_repo.save_engagement(eng)
    assert tmp_repo.get_engagement("ENG-DB-1") is not None

    run = AssessmentRun(
        run_id="RUN-DB-1",
        engagement_id=eng.engagement_id,
        mode=AssessmentMode.OFFLINE,
        profile=AssessmentProfile.QUICK,
    )
    tmp_repo.save_run(run)

    body = {
        "run_id": run.run_id,
        "test_id": "M01-001",
        "module_id": "M1",
        "sanitized_request": {"q": "hello"},
        "sanitized_response": {"a": "world"},
        "observations": ["ok"],
    }
    ev = EvidenceRecord(
        run_id=run.run_id,
        test_id="M01-001",
        module_id="M1",
        sanitized_request=body["sanitized_request"],
        sanitized_response=body["sanitized_response"],
        observations=body["observations"],
        sha256_hash=sha256_obj(body),
    )
    tmp_repo.save_evidence(ev)
    assert tmp_repo.verify_run_evidence(run.run_id)["valid"] is True

    # Simulate tampering in stored payload_json
    tampered = json.loads(ev.model_dump_json())
    tampered["sanitized_response"] = {"a": "tampered"}
    with tmp_repo.conn:
        tmp_repo.conn.execute(
            "UPDATE evidence_records SET payload_json = ? WHERE evidence_id = ?",
            (json.dumps(tampered), ev.evidence_id),
        )
    check = tmp_repo.verify_run_evidence(run.run_id)
    assert check["valid"] is False
    assert ev.evidence_id in check["mismatches"]

    tmp_repo.record_audit(AuditEntry(engagement_id=eng.engagement_id, actor="tester", action="checked"))
    assert len(tmp_repo.get_audit_log(eng.engagement_id)) == 1
