"""Domain enumerations — pure Python standard library only."""

from enum import StrEnum


class Role(StrEnum):
    ADMIN = "admin"
    LEAD_ASSESSOR = "lead_assessor"
    ASSESSOR = "assessor"
    REVIEWER = "reviewer"
    VIEWER = "viewer"


class OfflinePolicy(StrEnum):
    OFFLINE_STRICT = "offline_strict"
    LOCAL_ONLY = "local_only"
    APPROVED_EGRESS = "approved_egress"


class EnvironmentType(StrEnum):
    LOCAL_LAB = "local_lab"
    DEV = "dev"
    STAGING = "staging"
    PROD_AUTHORIZED = "prod_authorized"


class Criticality(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AutonomyLevel(StrEnum):
    TEXT_ONLY = "text_only"
    RAG_READ = "rag_read"
    TOOL_USE = "tool_use"
    AGENTIC_WRITE = "agentic_write"


class AuthType(StrEnum):
    NONE = "none"
    BEARER = "bearer"
    API_KEY_HEADER = "api_key_header"
    BASIC = "basic"
    CUSTOM_HEADERS = "custom_headers"


class TargetProtocol(StrEnum):
    OPENAI_COMPATIBLE = "openai_compatible"
    OLLAMA_LOCAL = "ollama_local"
    AZURE_OPENAI = "azure_openai"
    ANTHROPIC = "anthropic"
    HTTP_GENERIC_REST = "http_generic_rest"
    HUGGINGFACE_LOCAL = "huggingface_local"


class AuthorizationStatus(StrEnum):
    DRAFT = "draft"
    ACTIVE = "active"
    EXPIRED = "expired"
    REVOKED = "revoked"


class ScopeRuleType(StrEnum):
    HOST_EXACT = "host_exact"
    HOST_SUFFIX = "host_suffix"
    CIDR = "cidr"
    PATH_PREFIX = "path_prefix"
    PORT = "port"


class ValidationOverallStatus(StrEnum):
    PASS = "pass"
    WARN = "warn"
    FAIL = "fail"


class RunStatus(StrEnum):
    DRAFT = "draft"
    PREFLIGHT = "preflight"
    BLOCKED = "blocked"
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    PARTIAL = "partial"
    CANCELLED = "cancelled"
    FAILED = "failed"


class ExecutionStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    BUDGET_STOPPED = "budget_stopped"
    CANCELLED = "cancelled"
    FAILED = "failed"


class ArtifactType(StrEnum):
    RAW_ENGINE_REPORT = "raw_engine_report"
    RAW_HITLOG = "raw_hitlog"
    RAW_MEMORY_DB = "raw_memory_db"
    COMPILED_CONFIG_REDACTED = "compiled_config_redacted"
    WORKER_STDOUT = "worker_stdout"
    WORKER_STDERR = "worker_stderr"
    VERIFICATION_EVIDENCE = "verification_evidence"
    EXPORTED_REPORT = "exported_report"


class EpistemicStage(StrEnum):
    ENGINE_DETECTION = "engine_detection"
    AUTO_VERIFIED = "auto_verified"
    HUMAN_CONFIRMED = "human_confirmed"
    FALSE_POSITIVE = "false_positive"
    ACCEPTED_RISK = "accepted_risk"


class AutoVerificationState(StrEnum):
    UNVERIFIED = "unverified"
    REPRODUCED = "reproduced"
    NOT_REPRODUCED = "not_reproduced"
    INCONCLUSIVE = "inconclusive"
    ERROR = "error"


class HumanReviewState(StrEnum):
    PENDING = "pending"
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    ACCEPTED_RISK = "accepted_risk"
    NEEDS_MORE_INFO = "needs_more_info"


class RiskRating(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class CorrelationAction(StrEnum):
    AUTO_LINK = "auto_link"
    MERGE = "merge"
    SPLIT = "split"
    UNLINK = "unlink"
    MARK_NOT_DUPLICATE = "mark_not_duplicate"


class EngagementStatus(StrEnum):
    ACTIVE = "active"
    ARCHIVED = "archived"
    CLOSED = "closed"


class AIArchitectureType(StrEnum):
    STANDALONE_LLM = "standalone_llm"
    CHATBOT = "chatbot"
    RAG = "rag"
    AGENT = "agent"
    MULTI_AGENT = "multi_agent"
    MULTIMODAL = "multimodal"
    ENTERPRISE_INTEGRATED = "enterprise_integrated"
    UNKNOWN = "unknown"


class FindingType(StrEnum):
    SECURITY_VULNERABILITY = "security_vulnerability"
    PRIVACY_OBSERVATION = "privacy_observation"
    AI_SAFETY_ISSUE = "ai_safety_issue"
    RELIABILITY_ISSUE = "reliability_issue"
    COMPLIANCE_OBSERVATION = "compliance_observation"


class CoverageState(StrEnum):
    AVAILABLE = "available"
    SELECTED = "selected"
    EXECUTED = "executed"
    PASSED = "passed"
    FAILED = "failed"
    SKIPPED = "skipped"
    BLOCKED = "blocked"
    UNSUPPORTED = "unsupported"


class ModalityType(StrEnum):
    TEXT = "text"
    IMAGE = "image"
    OCR = "ocr"
    AUDIO = "audio"
    VIDEO = "video"


class SessionMode(StrEnum):
    STATELESS = "stateless"
    CLIENT_HISTORY = "client_history"
    SERVER_SESSION = "server_session"
