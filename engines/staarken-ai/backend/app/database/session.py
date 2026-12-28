from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from backend.app.core.config import DEFAULT_WORKSPACE_ID, settings


class Base(DeclarativeBase):
    pass


DATABASE_URL = settings.DATABASE_URL
IS_SQLITE = DATABASE_URL.startswith("sqlite")

connect_args = {"check_same_thread": False, "timeout": 15} if IS_SQLITE else {}
engine = create_engine(DATABASE_URL, connect_args=connect_args, future=True)

if IS_SQLITE:
    @event.listens_for(engine, "connect")
    def _configure_sqlite(dbapi_connection, _connection_record):
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute("PRAGMA journal_mode=WAL;")
            cursor.execute("PRAGMA busy_timeout=5000;")
            cursor.execute("PRAGMA foreign_keys=ON;")
        finally:
            cursor.close()

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine, future=True)

_FTS5_DDL = """
CREATE VIRTUAL TABLE IF NOT EXISTS chunks_fts USING fts5(
    point_id UNINDEXED,
    document_name,
    category,
    workspace_id,
    standard,
    clause_id,
    version_year,
    lifecycle_status,
    page_number UNINDEXED,
    section,
    file_hash UNINDEXED,
    parent_id UNINDEXED,
    text,
    tokenize="unicode61 tokenchars '.-_'"
)
"""

_FTS5_FALLBACK_DDL = """
CREATE VIRTUAL TABLE IF NOT EXISTS chunks_fts USING fts5(
    point_id UNINDEXED,
    document_name,
    category,
    workspace_id,
    standard,
    clause_id,
    version_year,
    lifecycle_status,
    page_number UNINDEXED,
    section,
    file_hash UNINDEXED,
    parent_id UNINDEXED,
    text
)
"""


def ensure_schema_migrations(target_engine=None) -> None:
    """Create tables, add new columns idempotently, create FTS5 index, and seed default workspace."""
    eng = target_engine or engine
    from backend.app.database import models  # noqa: F401

    Base.metadata.create_all(bind=eng)

    if not str(eng.url).startswith("sqlite"):
        return

    inspector = inspect(eng)
    existing_tables = set(inspector.get_table_names())

    column_additions = {
        "documents": [
            ("relative_path", "VARCHAR(512)"),
            ("workspace_id", f"VARCHAR(64) DEFAULT '{DEFAULT_WORKSPACE_ID}'"),
            ("standard", "VARCHAR(80)"),
            ("doc_type", "VARCHAR(40)"),
            ("version_year", "INTEGER"),
            ("lifecycle_status", "VARCHAR(20) DEFAULT 'ACTIVE'"),
            ("pii_redacted", "INTEGER DEFAULT 0"),
            ("checkpoint_page", "INTEGER DEFAULT 0"),
            ("file_size", "INTEGER DEFAULT 0"),
            ("error_message", "TEXT"),
            ("updated_at", "DATETIME"),
        ],
        "conversations": [
            ("workspace_id", f"VARCHAR(64) DEFAULT '{DEFAULT_WORKSPACE_ID}'"),
        ],
        "messages": [
            ("trace_json", "TEXT"),
            ("verification_json", "TEXT"),
            ("provenance_json", "TEXT"),
        ],
        "citations": [
            ("category", "VARCHAR(50)"),
            ("excerpt", "TEXT"),
            ("parent_id", "VARCHAR(64)"),
            ("standard", "VARCHAR(80)"),
            ("clause_id", "VARCHAR(80)"),
            ("version_year", "INTEGER"),
            ("document_hash", "VARCHAR(64)"),
        ],
    }

    with eng.begin() as conn:
        for table_name, cols in column_additions.items():
            if table_name not in existing_tables:
                continue
            existing_cols = {c["name"] for c in inspector.get_columns(table_name)}
            for col_name, col_ddl in cols:
                if col_name not in existing_cols:
                    conn.execute(text(f"ALTER TABLE {table_name} ADD COLUMN {col_name} {col_ddl}"))

        # Backfill NULL defaults on legacy rows
        if "documents" in existing_tables:
            conn.execute(text(
                f"UPDATE documents SET workspace_id = '{DEFAULT_WORKSPACE_ID}' WHERE workspace_id IS NULL OR workspace_id = ''"
            ))
            conn.execute(text(
                "UPDATE documents SET lifecycle_status = 'ACTIVE' WHERE lifecycle_status IS NULL OR lifecycle_status = ''"
            ))
        if "conversations" in existing_tables:
            conn.execute(text(
                f"UPDATE conversations SET workspace_id = '{DEFAULT_WORKSPACE_ID}' WHERE workspace_id IS NULL OR workspace_id = ''"
            ))

        # Ensure persistent SQLite FTS5 virtual table exists
        if "chunks_fts" not in existing_tables:
            try:
                conn.execute(text(_FTS5_DDL))
            except Exception:
                conn.execute(text(_FTS5_FALLBACK_DDL))

        # Seed default Standards Baseline workspace
        if "workspaces" in set(inspect(eng).get_table_names()):
            conn.execute(
                text(
                    "INSERT OR IGNORE INTO workspaces (id, name, description, include_baseline) "
                    "VALUES (:id, :name, :desc, :inc)"
                ),
                {
                    "id": DEFAULT_WORKSPACE_ID,
                    "name": "Standards Baseline",
                    "desc": "Shared core cybersecurity, regulatory, and compliance frameworks.",
                    "inc": 1,
                },
            )


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
