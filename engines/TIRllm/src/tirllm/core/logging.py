"""Structured JSON logger with automatic secret redaction."""

from __future__ import annotations

import json
import logging
import sys
from datetime import UTC, datetime
from typing import Any

from tirllm.core.secrets import redact_text


class _JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": redact_text(record.getMessage()),
        }
        event = getattr(record, "event", None)
        if event:
            payload["event"] = event
        fields = getattr(record, "fields", None)
        if isinstance(fields, dict):
            sanitized_fields = {}
            for k, v in fields.items():
                if isinstance(v, str):
                    sanitized_fields[k] = redact_text(v)
                else:
                    sanitized_fields[k] = v
            payload["fields"] = sanitized_fields
        if record.exc_info:
            payload["exception"] = redact_text(self.formatException(record.exc_info))
        return json.dumps(payload, default=str, ensure_ascii=False)


def configure_logging(level: str = "INFO") -> logging.Logger:
    """Configure root TIRllm structured JSON logger."""
    logger = logging.getLogger("tirllm")
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    if not logger.handlers:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(_JsonFormatter())
        logger.addHandler(handler)
    logger.propagate = False
    return logger


def log_event(logger: logging.Logger, level: int, message: str, event: str, **fields: Any) -> None:
    """Emit a structured event log entry with secret scrubbing."""
    logger.log(level, message, extra={"event": event, "fields": fields})
