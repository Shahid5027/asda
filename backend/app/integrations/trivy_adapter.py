"""Independent Trivy SCA & IaC/config scanner adapter executing inside an isolated container."""

from __future__ import annotations

import json
import logging
from pathlib import Path

from app.core.config import Settings
from app.integrations.base import AdapterResult, ScanExecutionContext, ScannerAdapter
from app.services.finding_normalizer import make_meta_finding, normalize_trivy_payload
from app.workers.container_runner import (
    ContainerSpec,
    is_docker_available,
    run_isolated_container,
)

logger = logging.getLogger(__name__)

DEFAULT_TRIVY_IMAGE = "aquasec/trivy:latest"


def _trivy_cache_dir(settings: Settings) -> Path:
    if settings.trivy_cache_dir is not None:
        return settings.trivy_cache_dir.resolve()
    return (settings.storage_root / "trivy-cache").resolve()


class TrivyAdapter(ScannerAdapter):
    """Runs Trivy `fs` (`vuln,misconfig`) inside a networkless read-only Docker container."""

    name = "trivy"
    supported_sources = ("zip",)

    def __init__(self, *, image: str = DEFAULT_TRIVY_IMAGE) -> None:
        self.image = image

    def run(self, ctx: ScanExecutionContext) -> AdapterResult:
        if ctx.workspace_dir is None or not ctx.workspace_dir.exists():
            return AdapterResult(
                scanner_name=self.name,
                status="failed",
                findings=[
                    make_meta_finding(
                        scanner_source=self.name,
                        kind="scan-error",
                        title="Trivy workspace directory missing",
                        description="No extracted project workspace was available to scan.",
                        recommendation="Re-upload the ZIP archive and run the scan again.",
                    )
                ],
                error_message="Workspace directory missing.",
            )

        if not ctx.settings.docker_execution_enabled or not is_docker_available():
            return AdapterResult(
                scanner_name=self.name,
                status="skipped",
                findings=[
                    make_meta_finding(
                        scanner_source=self.name,
                        kind="not-installed",
                        title="Docker daemon unavailable for isolated Trivy worker",
                        description="Trivy requires Docker isolation; Docker daemon could not be reached.",
                        recommendation="Start Docker Desktop and re-run the scan.",
                    )
                ],
                error_message="Docker daemon unavailable.",
            )

        cache_dir = _trivy_cache_dir(ctx.settings)
        db_file = cache_dir / "db" / "trivy.db"
        if not db_file.exists():
            return AdapterResult(
                scanner_name=self.name,
                status="failed",
                findings=[
                    make_meta_finding(
                        scanner_source=self.name,
                        kind="not-configured",
                        title="Controlled Trivy vulnerability DB not initialized",
                        description="Expected offline Trivy DB at storage/trivy-cache/db/trivy.db was missing.",
                        recommendation="Run Trivy DB sync (`trivy fs --download-db-only`) into storage/trivy-cache.",
                    )
                ],
                error_message="Controlled Trivy DB cache missing.",
            )

        ctx.output_dir.mkdir(parents=True, exist_ok=True)
        raw_report = ctx.output_dir / "trivy.json"

        spec = ContainerSpec(
            image=self.image,
            command=(
                "fs",
                "--cache-dir",
                "/cache",
                "--skip-db-update",
                "--skip-check-update",
                "--skip-version-check",
                "--offline-scan",
                "--scanners",
                "vuln,misconfig",
                "--format",
                "json",
                "--output",
                "/output/trivy.json",
                "/workspace",
            ),
            workspace_dir=ctx.workspace_dir,
            output_dir=ctx.output_dir,
            extra_ro_mounts=((cache_dir, "/cache"),),
            allow_network=False,
            memory_limit=ctx.settings.worker_memory_limit,
            cpu_limit=ctx.settings.worker_cpu_limit,
            pids_limit=ctx.settings.worker_pids_limit,
            timeout_seconds=ctx.settings.worker_timeout_seconds,
            user="1000:1000",
            read_only_root=True,
            env=(("HOME", "/tmp"),),
        )

        exec_res = run_isolated_container(spec, cancel_event=ctx.cancel_event)

        if exec_res.cancelled:
            return AdapterResult(
                scanner_name=self.name,
                status="cancelled",
                container_id=exec_res.container_name,
                findings=[
                    make_meta_finding(
                        scanner_source=self.name,
                        kind="command-error",
                        title="Trivy scan cancelled",
                        description="Execution was cancelled before Trivy finished.",
                        recommendation="Re-run the scan if full SCA and IaC coverage is needed.",
                    )
                ],
            )

        if exec_res.timed_out:
            return AdapterResult(
                scanner_name=self.name,
                status="timed_out",
                container_id=exec_res.container_name,
                findings=[
                    make_meta_finding(
                        scanner_source=self.name,
                        kind="timeout",
                        title="Trivy worker timed out",
                        description=f"Trivy exceeded timeout of {spec.timeout_seconds}s.",
                        recommendation="Increase WORKER_TIMEOUT_SECONDS or split large monorepos.",
                    )
                ],
                error_message="Trivy execution timed out.",
            )

        if exec_res.exit_code != 0 or not raw_report.exists():
            err_msg = (exec_res.stderr or exec_res.stdout or "Trivy failed without output.")[:500]
            return AdapterResult(
                scanner_name=self.name,
                status="failed",
                exit_code=exec_res.exit_code,
                container_id=exec_res.container_name,
                error_message=err_msg,
                findings=[
                    make_meta_finding(
                        scanner_source=self.name,
                        kind="scan-error",
                        title="Trivy scan failed",
                        description=err_msg,
                        recommendation="Ensure aquasec/trivy image and trivy-cache DB are intact.",
                    )
                ],
            )

        try:
            raw_text = raw_report.read_text(encoding="utf-8", errors="replace").strip()
            payload = json.loads(raw_text) if raw_text else {}
        except (OSError, json.JSONDecodeError) as exc:
            return AdapterResult(
                scanner_name=self.name,
                status="failed",
                exit_code=exec_res.exit_code,
                container_id=exec_res.container_name,
                error_message=str(exc),
                findings=[
                    make_meta_finding(
                        scanner_source=self.name,
                        kind="json-parse-error",
                        title="Trivy JSON output could not be parsed",
                        description=str(exc)[:500],
                        recommendation="Inspect raw Trivy report output for truncation.",
                    )
                ],
            )

        findings = normalize_trivy_payload(payload, ctx.workspace_dir)
        return AdapterResult(
            scanner_name=self.name,
            status="completed",
            findings=findings,
            exit_code=exec_res.exit_code,
            container_id=exec_res.container_name,
        )
