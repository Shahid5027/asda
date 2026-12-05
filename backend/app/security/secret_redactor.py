"""Centralized secret redaction utility for reports, findings, logs, and AI prompts."""

from __future__ import annotations

import re

_SECRET_VALUE_PATTERNS = (
    # Cloud & SaaS provider token formats
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bASIA[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b"),
    re.compile(r"\bsk-or-v1-[A-Za-z0-9]{16,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
    re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
    # Generic assignment of high-entropy literal secrets
    re.compile(
        r"""(?i)\b([A-Z0-9_]*(?:SECRET|API_KEY|ACCESS_KEY|AUTH_TOKEN|PRIVATE_KEY|PASSWORD|CLIENT_SECRET|TOKEN)[A-Z0-9_]*)\s*([:=])\s*(['"])([^'"\n]{8,})\3"""
    ),
)


def redact_secrets(text: str, extra_secrets: tuple[str, ...] = ()) -> str:
    """Replace any detected secret material with [REDACTED]."""
    if not text:
        return text

    sanitized = text
    for literal in extra_secrets:
        if literal and len(literal) >= 6:
            sanitized = sanitized.replace(literal, "[REDACTED]")

    for idx, pattern in enumerate(_SECRET_VALUE_PATTERNS):
        if idx == len(_SECRET_VALUE_PATTERNS) - 1:
            sanitized = pattern.sub(r"\1\2\3[REDACTED]\3", sanitized)
        else:
            sanitized = pattern.sub("[REDACTED]", sanitized)
    return sanitized
