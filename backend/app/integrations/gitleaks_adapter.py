"""Independent Gitleaks secret detection adapter executing inside an isolated container.

Always enforces `--redact=100` so raw secret values never enter JSON reports, logs,
databases, or AI prompts.
"""

from __future__ import annotations

import json
import logging

from app.integrations.base import AdapterResult, ScanExecutionContext, ScannerAdapter
from app.services.finding_normalizer import make_meta_finding, normalize_gitleaks_payload
from app.workers.container_runner import (
    ContainerSpec,
    is_docker_available,
    run_isolated_container,
)

logger = logging.getLogger(__name__)

DEFAULT_GITLEAKS_IMAGE = "zricethezav/gitleaks:latest"


class GitleaksAdapter(ScannerAdapter):
    """Runs `gitleaks dir --redact=100` inside an air-gapped read-only Docker container."""

    name = "gitleaks"
    supported_sources = ("zip",)

    def __init__(self, *, image: str = DEFAULT_GITLEAKS_IMAGE) -> None:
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
                        title="Gitleaks workspace directory missing",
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
                        title="Docker daemon unavailable for isolated Gitleaks worker",
                        description="Gitleaks requires Docker isolation; Docker daemon could not be reached.",
                        recommendation="Start Docker Desktop and re-run the scan.",
                    )
                ],
                error_message="Docker daemon unavailable.",
            )

        ctx.output_dir.mkdir(parents=True, exist_ok=True)
        raw_report = ctx.output_dir / "gitleaks.json"

        # Mandatory command per specification: force --redact=100, --no-banner, --exit-code 0
        spec = ContainerSpec(
            image=self.image,
            command=(
                "dir",
                "--report-format",
                "json",
                "--report-path",
                "/output/gitleaks.json",
                "--redact=100",
                "--no-banner",
                "--exit-code",
                "0",
                "/workspace",
            ),
            workspace_dir=ctx.workspace_dir,
            output_dir=ctx.output_dir,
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
                        title="Gitleaks scan cancelled",
                        description="Execution was cancelled before Gitleaks finished.",
                        recommendation="Re-run the scan for complete secret detection coverage.",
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
                        title="Gitleaks worker timed out",
                        description=f"Gitleaks exceeded timeout of {spec.timeout_seconds}s.",
                        recommendation="Increase WORKER_TIMEOUT_SECONDS or exclude large vendor assets.",
                    )
                ],
                error_message="Gitleaks execution timed out.",
            )

        if exec_res.exit_code not in {0, 1}:
            err_msg = (exec_res.stderr or exec_res.stdout or "Gitleaks failed.")[:500]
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
                        title="Gitleaks scan failed",
                        description=err_msg,
                        recommendation="Ensure zricethezav/gitleaks image is available and inspect worker stderr.",
                    )
                ],
            )

        try:
            raw_text = raw_report.read_text(encoding="utf-8", errors="replace").strip() if raw_report.exists() else "[]"
            data = json.loads(raw_text) if raw_text else []
            records = data if isinstance(data, list) else []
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
                        title="Gitleaks JSON output could not be parsed",
                        description=str(exc)[:500],
                        recommendation="Inspect raw Gitleaks output format.",
                    )
                ],
            )

        for rec in records:
            if isinstance(rec, dict) and isinstance(rec.get("File"), str):
                fp = rec["File"]
                if fp.startswith("/workspace/"):
                    rec["File"] = fp[len("/workspace/") :]
                elif fp == "/workspace":
                    rec["File"] = "."

        findings = normalize_gitleaks_payload(records, ctx.workspace_dir)
        return AdapterResult(
            scanner_name=self.name,
            status="completed",
            findings=findings,
            exit_code=exec_res.exit_code,
            container_id=exec_res.container_name,
        )
