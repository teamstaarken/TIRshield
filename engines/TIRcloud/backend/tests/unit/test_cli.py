from __future__ import annotations

from pathlib import Path

from backend.app import cli
from backend.app.core.database import Base, get_engine


def test_cli_seed_and_export(tmp_path: Path, monkeypatch) -> None:
    db_file = tmp_path / "cli_test.db"
    test_engine = get_engine(f"sqlite:///{db_file.as_posix()}")
    Base.metadata.create_all(bind=test_engine)

    from sqlalchemy.orm import sessionmaker

    TestSession = sessionmaker(
        bind=test_engine, autoflush=False, autocommit=False, expire_on_commit=False
    )
    monkeypatch.setattr(cli, "SessionLocal", TestSession)
    monkeypatch.setattr(cli, "init_db", lambda: Base.metadata.create_all(bind=test_engine))

    out_dir = tmp_path / "reports"
    assert cli.main(["seed-demo", "--run-id", "run-cli-demo"]) == 0
    assert cli.main(["export-run", "--run-id", "run-cli-demo", "--format", "json", "--out-dir", str(out_dir)]) == 0
    assert (out_dir / "run-cli-demo.json").exists()

    test_engine.dispose()
