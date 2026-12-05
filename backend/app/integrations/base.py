"""Base interfaces for modular scanner adapters."""

from __future__ import annotations

import threading
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from app.core.config import Settings
from app.services.finding_normalizer import NormalizedFinding


@dataclass(frozen=True)
class ScanExecutionContext:
    """Immutable context supplied to each scanner adapter during a scan job."""

    scan_id: str
    project_id: str
    source_type: str  # "zip" | "url"
    workspace_dir: Path | None
    target_url: str | None
    output_dir: Path
    settings: Settings
    cancel_event: threading.Event
    domain_verified: bool = False
    authorization_confirmed: bool = False
    detected_stack: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class AdapterResult:
    """Output returned by a single ScannerAdapter execution."""

    scanner_name: str
    status: str  # "completed" | "failed" | "timed_out" | "cancelled" | "skipped"
    findings: list[NormalizedFinding] = field(default_factory=list)
    exit_code: int | None = None
    container_id: str | None = None
    error_message: str | None = None


class ScannerAdapter(ABC):
    """Contract implemented by every independent CyberShield scanner adapter."""

    name: str
    supported_sources: tuple[str, ...] = ("zip",)
    opt_in_only: bool = False

    def supports(self, source_type: str) -> bool:
        return source_type in self.supported_sources

    @abstractmethod
    def run(self, ctx: ScanExecutionContext) -> AdapterResult:
        """Execute the scanner cleanly and return normalized findings or failure metadata."""
