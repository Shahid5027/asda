"""Scanner adapter registry and shared orchestrator singleton."""

from __future__ import annotations

from functools import lru_cache

from app.integrations.base import ScannerAdapter
from app.integrations.gitleaks_adapter import GitleaksAdapter
from app.integrations.semgrep_adapter import SemgrepAdapter
from app.integrations.strix_adapter import StrixAdapter
from app.integrations.trivy_adapter import TrivyAdapter
from app.integrations.web_passive_adapter import WebPassiveAdapter
from app.integrations.zap_adapter import ZapAdapter
from app.workers.orchestrator import ScanOrchestrator


def build_default_adapters() -> list[ScannerAdapter]:
    """Instantiate enabled scanner adapters."""
    return [
        SemgrepAdapter(),
        TrivyAdapter(),
        GitleaksAdapter(),
        WebPassiveAdapter(),
        ZapAdapter(),
        StrixAdapter(),
    ]


@lru_cache(maxsize=1)
def get_orchestrator() -> ScanOrchestrator:
    """Return shared ScanOrchestrator singleton."""
    return ScanOrchestrator(adapters=build_default_adapters())
