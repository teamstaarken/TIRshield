"""Performance, scale (large inventories/users/findings), and checkpoint-resume tests."""

from __future__ import annotations

import sqlite3
import time
from pathlib import Path

from tirdb.core.models import EngagementRecord, Finding, SafetyOptions, Severity, TargetAsset
from tirdb.core.secrets import EncryptedSecretVault
from tirdb.core.storage import TIRdbStorage
from tirdb.engine.orchestrator import AssessmentOrchestrator
from tirdb.modules import resolve_modules
from tirdb.reporting import ReportGenerator


def test_large_finding_volume_and_interrupted_resume(
    tmp_path: Path, storage: TIRdbStorage, vault: EncryptedSecretVault
) -> None:
    eng = EngagementRecord(
        engagement_id="ENG-PERF-01",
        client_name="Scale Corp",
        authorized_targets=["localhost", str(tmp_path)],
        evidence_directory=str(tmp_path / "ev"),
    )
    storage.save_engagement(eng)

    # 1. Generate 250 findings and benchmark JSON/HTML/CSV/MD report generation
    bulk_findings = [
        Finding(
            finding_id=f"TIRDB-{i:03d}",
            title=f"Bulk Security Issue #{i}",
            severity=Severity.HIGH if i % 3 == 0 else Severity.MEDIUM,
            cwe="CWE-284",
            database_type="postgresql",
            database_version="15.3",
            host=f"10.10.{i // 250}.{i % 250}",
            port=5432,
            affected_component=f"role_{i}",
            description="Synthetic large-scale inventory finding.",
            impact="Privilege impact.",
            evidence="Captured role grant metadata.",
            reproduction_steps=["Query pg_roles."],
            poc=f"role_{i}",
            root_cause="Over-permissioned role.",
            remediation="Restrict role permissions.",
            engagement_id="ENG-PERF-01",
            module_id="M05",
            check_id=f"SCALE-{i}",
        )
        for i in range(1, 251)
    ]
    t0 = time.monotonic()
    storage.save_findings("ENG-PERF-01", bulk_findings)
    gen = ReportGenerator(storage=storage)
    outs = gen.generate(
        engagement_id="ENG-PERF-01",
        output_dir=tmp_path / "scale_reports",
        formats=["html", "json", "csv", "md"],
    )
    elapsed = time.monotonic() - t0
    assert all(p.exists() for p in outs)
    assert elapsed < 10.0

    # 2. Interrupted & Resumed Assessment checkpoint verification
    db_file = tmp_path / "resume_test.sqlite"
    with sqlite3.connect(db_file) as c:
        c.execute("CREATE TABLE t1 (id INTEGER PRIMARY KEY)")
        c.commit()
    tgt = TargetAsset(engagement_id="ENG-PERF-01", host="localhost", database_type="sqlite", sqlite_path=str(db_file))
    orch = AssessmentOrchestrator(storage=storage, vault=vault)

    # Simulate checkpoint where M01 and M02 already completed before interruption
    checkpoint = {"completed_steps": [f"{tgt.target_id}::M01", f"{tgt.target_id}::M02"]}
    executed_modules: list[str] = []
    summary = orch.run_assessment(
        engagement=eng,
        targets=[tgt],
        module_names=["discovery", "authentication", "encryption", "audit"],
        safety_options=SafetyOptions(read_only=True),
        progress_callback=lambda res, i, tot: executed_modules.append(res.module_id),
        resume_checkpoint=checkpoint,
    )
    assert summary.status == "Completed"
    assert "M01" not in executed_modules and "M02" not in executed_modules
    assert "M07" in executed_modules and "M09" in executed_modules
