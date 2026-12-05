"""Structured JSON logging with basic secret redaction."""

from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timezone
from typing import Any

_SENSITIVE_PATTERNS = (
    re.compile(r"(Bearer\s+)[A-Za-z0-9._\-]+", re.IGNORECASE),
    re.compile(r"(sk-or-v1-|ghp_|github_pat_|AKIA)[A-Za-z0-9_\-]+"),
    re.compile(r'(["\']?(?:api_key|token|secret|password)["\']?\s*[:=]\s*["\']?)[^\s"\',}]+', re.IGNORECASE),
)


def redact_sensitive_text(message: str) -> str:
    """Mask potential bearer tokens and credential patterns in log output."""
    masked = message
    for pattern in _SENSITIVE_PATTERNS:
        if pattern.groups >= 1:
            masked = pattern.sub(r"\1[REDACTED]", masked)
        else:
            masked = pattern.sub("[REDACTED]", masked)
    return masked


class StructuredJsonFormatter(logging.Formatter):
    """Emit logs as single-line JSON objects with redacted messages."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": redact_sensitive_text(record.getMessage()),
        }
        if hasattr(record, "request_id"):
            payload["request_id"] = record.request_id
        if record.exc_info:
            payload["exception"] = redact_sensitive_text(self.formatException(record.exc_info))
        return json.dumps(payload, ensure_ascii=False)


def configure_logging(level: str = "INFO") -> None:
    """Configure root logger for structured JSON output."""
    root = logging.getLogger()
    root.handlers.clear()
    handler = logging.StreamHandler()
    handler.setFormatter(StructuredJsonFormatter())
    root.addHandler(handler)
    root.setLevel(getattr(logging, level.upper(), logging.INFO))
