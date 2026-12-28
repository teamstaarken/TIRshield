import os
import sys
from pathlib import Path
from typing import Dict, List, Set, Tuple
from dotenv import load_dotenv
from pydantic import BaseModel, Field


def get_resource_dir() -> Path:
    """Read-only bundled assets directory (PyInstaller _MEIPASS or repo root)."""
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS).resolve()
    return Path(__file__).resolve().parents[3]


def get_data_root() -> Path:
    """Persistent writable workstation directory (beside .exe or repo root)."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parents[3]


def normalize_ollama_url(raw_host: str | None) -> str:
    """Normalize OLLAMA_HOST to an explicit Windows-safe loopback HTTP URL."""
    host = (raw_host or "http://127.0.0.1:11434").strip()
    if "0.0.0.0" in host:
        host = host.replace("0.0.0.0", "127.0.0.1")
    if "://localhost" in host or host.startswith("localhost"):
        host = host.replace("localhost", "127.0.0.1")
    if not host.startswith("http://") and not host.startswith("https://"):
        host = f"http://{host}"
    return host.rstrip("/")


def _env_bool(name: str, default: bool) -> bool:
    val = os.getenv(name)
    if val is None:
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


def _env_int(name: str, default: int) -> int:
    val = os.getenv(name)
    if val is None or not val.strip():
        return default
    try:
        return int(val.strip())
    except ValueError:
        return default


def _env_float(name: str, default: float) -> float:
    val = os.getenv(name)
    if val is None or not val.strip():
        return default
    try:
        return float(val.strip())
    except ValueError:
        return default


_DATA_ROOT = get_data_root()
_RESOURCE_DIR = get_resource_dir()
load_dotenv(_DATA_ROOT / ".env", override=False)

DEFAULT_WORKSPACE_ID = "baseline"

FOLDER_MAP: Dict[str, str] = {
    "vapt": "VAPT",
    "compliance": "Compliance",
    "cloud-security": "Cloud Security",
    "cloud": "Cloud Security",
    "vciso": "vCISO",
    "redteam": "Red Team",
    "policies": "Policies",
    "sops": "Policies",
    "other": "Other",
}

SUBFOLDERS: List[str] = [
    "vapt",
    "compliance",
    "cloud-security",
    "vciso",
    "redteam",
    "policies",
    "other",
]

UI_FOLDERS: List[Dict[str, str]] = [
    {"key": "vapt", "category": "VAPT", "label": "VAPT & Attacks"},
    {"key": "compliance", "category": "Compliance", "label": "Compliance & Audits"},
    {"key": "cloud-security", "category": "Cloud Security", "label": "Cloud Security"},
    {"key": "vciso", "category": "vCISO", "label": "vCISO & Strategy"},
    {"key": "redteam", "category": "Red Team", "label": "Red Team Operations"},
    {"key": "policies", "category": "Policies", "label": "Policies & SOPs"},
    {"key": "other", "category": "Other", "label": "Other Documents"},
]

ARCHIVE_EXTENSIONS: Tuple[str, ...] = (".tar.gz", ".tar.bz2", ".tgz", ".tar", ".zip", ".7z", ".rar")

SUPPORTED_EXTENSIONS: Set[str] = {
    ".pdf", ".docx",
    ".png", ".jpg", ".jpeg", ".tiff", ".bmp",
    ".xlsx", ".csv", ".tsv",
    ".txt", ".md", ".json", ".yaml", ".yml", ".xml", ".py", ".sh", ".log", ".conf", ".ini",
}

ALLOWED_UPLOAD_EXTENSIONS: Set[str] = SUPPORTED_EXTENSIONS | {".zip", ".tar", ".tgz", ".gz", ".bz2", ".7z"}

MODEL_PROFILE_DEFAULTS: Dict[str, Dict[str, object]] = {
    "fast": {"label": "Fast Q&A", "temperature": 0.15, "num_predict": 1024, "top_k": 5},
    "balanced": {"label": "Balanced Analyst", "temperature": 0.15, "num_predict": 2048, "top_k": 8},
    "audit": {"label": "Deep Compliance Audit", "temperature": 0.05, "num_predict": 3072, "top_k": 12},
}


class Settings(BaseModel):
    PROJECT_NAME: str = "Staarken AI Knowledge Platform"
    VERSION: str = "3.0.0"

    # Server
    HOST: str = Field(default_factory=lambda: os.getenv("STAARKEN_HOST", "127.0.0.1"))
    PORT: int = Field(default_factory=lambda: _env_int("STAARKEN_PORT", 8000))
    CORS_ORIGINS: List[str] = Field(
        default_factory=lambda: [
            o.strip()
            for o in os.getenv(
                "CORS_ORIGINS",
                "http://127.0.0.1:8000,http://localhost:8000",
            ).split(",")
            if o.strip()
        ]
    )

    # Paths (single source of truth)
    RESOURCE_DIR: str = str(_RESOURCE_DIR)
    BASE_DIR: str = str(_DATA_ROOT)
    FRONTEND_DIR: str = str(_RESOURCE_DIR / "frontend")
    DATA_DIR: str = str(_DATA_ROOT / "data")
    DOCUMENTS_DIR: str = str(_DATA_ROOT / "data" / "documents")
    MODELS_DIR: str = str(_DATA_ROOT / "models")
    ONNX_RERANKER_DIR: str = Field(
        default_factory=lambda: os.getenv(
            "ONNX_RERANKER_DIR", str(_DATA_ROOT / "models" / "reranker")
        )
    )
    QDRANT_PATH: str = Field(
        default_factory=lambda: os.getenv("QDRANT_PATH", str(_DATA_ROOT / "qdrant_data"))
    )
    DB_PATH: str = Field(
        default_factory=lambda: os.getenv("STAARKEN_DB_PATH", str(_DATA_ROOT / "staarken.db"))
    )
    TABULAR_DB_PATH: str = Field(
        default_factory=lambda: os.getenv("TABULAR_DB_PATH", str(_DATA_ROOT / "tabular_data.db"))
    )
    DATABASE_URL: str = Field(
        default_factory=lambda: os.getenv(
            "DATABASE_URL",
            f"sqlite:///{(_DATA_ROOT / 'staarken.db').as_posix()}",
        )
    )
    COLLECTION_NAME: str = Field(
        default_factory=lambda: os.getenv("QDRANT_COLLECTION", "staarken_knowledge")
    )

    # Models & Ollama
    OLLAMA_BASE_URL: str = Field(
        default_factory=lambda: normalize_ollama_url(os.getenv("OLLAMA_HOST"))
    )
    LLM_MODEL: str = Field(default_factory=lambda: os.getenv("LLM_MODEL", "llama3:8b"))
    EMBEDDING_MODEL: str = Field(
        default_factory=lambda: os.getenv("EMBEDDING_MODEL", "embeddinggemma")
    )
    RERANKER_MODEL: str = Field(
        default_factory=lambda: os.getenv(
            "RERANKER_MODEL", "cross-encoder/ms-marco-MiniLM-L-6-v2"
        )
    )
    RERANKER_ENABLED: bool = Field(default_factory=lambda: _env_bool("RERANKER_ENABLED", True))
    RERANKER_LOCAL_ONLY: bool = Field(default_factory=lambda: _env_bool("RERANKER_LOCAL_ONLY", False))

    # Retrieval & Intelligence flags
    CANDIDATE_K: int = Field(default_factory=lambda: _env_int("CANDIDATE_K", 30))
    RERANK_CANDIDATES: int = Field(default_factory=lambda: _env_int("RERANK_CANDIDATES", 35))
    TOP_K: int = Field(default_factory=lambda: _env_int("TOP_K", 8))
    RRF_K: int = Field(default_factory=lambda: _env_int("RRF_K", 60))
    HYBRID_ENABLED: bool = Field(default_factory=lambda: _env_bool("HYBRID_ENABLED", True))
    FTS5_ENABLED: bool = Field(default_factory=lambda: _env_bool("FTS5_ENABLED", True))
    QUERY_REWRITE_ENABLED: bool = Field(default_factory=lambda: _env_bool("QUERY_REWRITE_ENABLED", True))
    DECOMPOSITION_ENABLED: bool = Field(default_factory=lambda: _env_bool("DECOMPOSITION_ENABLED", True))
    CROSS_REF_EXPANSION_ENABLED: bool = Field(default_factory=lambda: _env_bool("CROSS_REF_EXPANSION_ENABLED", True))
    PARENT_CHILD_ENABLED: bool = Field(default_factory=lambda: _env_bool("PARENT_CHILD_ENABLED", True))
    ACTIVE_ONLY_DEFAULT: bool = Field(default_factory=lambda: _env_bool("ACTIVE_ONLY_DEFAULT", True))
    RERANKER_MIN_PROB: float = Field(default_factory=lambda: _env_float("RERANKER_MIN_PROB", 0.05))
    RERANKER_EXACT_MATCH_MIN_PROB: float = Field(
        default_factory=lambda: _env_float("RERANKER_EXACT_MATCH_MIN_PROB", 0.02)
    )

    # Generation & Context Budget
    NUM_CTX: int = Field(default_factory=lambda: _env_int("NUM_CTX", 8192))
    NUM_PREDICT: int = Field(default_factory=lambda: _env_int("NUM_PREDICT", 2048))
    TEMPERATURE: float = Field(default_factory=lambda: _env_float("TEMPERATURE", 0.15))
    TOP_P: float = Field(default_factory=lambda: _env_float("TOP_P", 0.9))
    HISTORY_MAX_MESSAGES: int = Field(default_factory=lambda: _env_int("HISTORY_MAX_MESSAGES", 8))

    # Chunking, Privacy & Ingestion
    CHUNK_SIZE: int = Field(default_factory=lambda: _env_int("CHUNK_SIZE", 900))
    CHUNK_OVERLAP: int = Field(default_factory=lambda: _env_int("CHUNK_OVERLAP", 150))
    CHILD_CHUNK_SIZE: int = Field(default_factory=lambda: _env_int("CHILD_CHUNK_SIZE", 420))
    CHILD_OVERLAP: int = Field(default_factory=lambda: _env_int("CHILD_OVERLAP", 70))
    PARENT_CHUNK_SIZE: int = Field(default_factory=lambda: _env_int("PARENT_CHUNK_SIZE", 2200))
    EMBED_BATCH_SIZE: int = Field(default_factory=lambda: _env_int("EMBED_BATCH_SIZE", 16))
    PII_REDACTION_DEFAULT: bool = Field(default_factory=lambda: _env_bool("PII_REDACTION_DEFAULT", False))
    AUTO_WATCH_ENABLED: bool = Field(default_factory=lambda: _env_bool("AUTO_WATCH_ENABLED", False))
    WATCH_INTERVAL_SECONDS: int = Field(default_factory=lambda: _env_int("WATCH_INTERVAL_SECONDS", 15))
    MAX_UPLOAD_BYTES: int = Field(default_factory=lambda: _env_int("MAX_UPLOAD_BYTES", 100 * 1024 * 1024))
    MAX_ARCHIVE_EXTRACT_BYTES: int = Field(
        default_factory=lambda: _env_int("MAX_ARCHIVE_EXTRACT_BYTES", 250 * 1024 * 1024)
    )
    MAX_ARCHIVE_FILES: int = Field(default_factory=lambda: _env_int("MAX_ARCHIVE_FILES", 500))


settings = Settings()
