"""Independent Semgrep SAST scanner adapter executing inside an isolated container."""

from __future__ import annotations

import json
import logging
from pathlib import Path

from app.core.config import PROJECT_ROOT
from app.integrations.base import AdapterResult, ScanExecutionContext, ScannerAdapter
from app.services.finding_normalizer import make_meta_finding, normalize_semgrep_payload
from app.workers.container_runner import (
    ContainerSpec,
    is_docker_available,
    run_isolated_container,
)

logger = logging.getLogger(__name__)

DEFAULT_SEMGREP_IMAGE = "semgrep/semgrep:latest"
DEFAULT_RULES_FILE = PROJECT_ROOT / "integrations" / "semgrep" / "cybershield-rules.yml"


class SemgrepAdapter(ScannerAdapter):
    """Runs Semgrep CLI inside an air-gapped read-only Docker container."""

    name = "semgrep"
    supported_sources = ("zip",)

    def __init__(
        self,
        *,
        image: str = DEFAULT_SEMGREP_IMAGE,
        rules_file: Path = DEFAULT_RULES_FILE,
    ) -> None:
        self.image = image
        self.rules_file = rules_file

    def run(self, ctx: ScanExecutionContext) -> AdapterResult:
        if ctx.workspace_dir is None or not ctx.workspace_dir.exists():
            return AdapterResult(
                scanner_name=self.name,
                status="failed",
                findings=[
                    make_meta_finding(
                        scanner_source=self.name,
                        kind="scan-error",
                        title="Semgrep workspace directory missing",
                        description="No extracted project workspace was available to scan.",
                        recommendation="Re-upload the ZIP archive and run the scan again.",
                    )
                ],
                error_message="Workspace directory missing.",
            )

        if not self.rules_file.exists():
            return AdapterResult(
                scanner_name=self.name,
                status="failed",
                findings=[
                    make_meta_finding(
                        scanner_source=self.name,
                        kind="not-configured",
                        title="Semgrep ruleset file missing",
                        description=f"Expected ruleset at {self.rules_file.name} was not found.",
                        recommendation="Verify integrations/semgrep/cybershield-rules.yml exists.",
                    )
                ],
                error_message="Semgrep rules file missing.",
            )

        if not ctx.settings.docker_execution_enabled or not is_docker_available():
            return AdapterResult(
                scanner_name=self.name,
                status="skipped",
                findings=[
                    make_meta_finding(
                        scanner_source=self.name,
                        kind="not-installed",
                        title="Docker daemon unavailable for isolated Semgrep worker",
                        description="Semgrep requires Docker isolation; Docker daemon could not be reached.",
                        recommendation="Start Docker Desktop and re-run the scan.",
                    )
                ],
                error_message="Docker daemon unavailable.",
            )

        ctx.output_dir.mkdir(parents=True, exist_ok=True)
        raw_report = ctx.output_dir / "semgrep.json"

        spec = ContainerSpec(
            image=self.image,
            command=(
                "semgrep",
                "scan",
                "--config",
                "/rules/cybershield-rules.yml",
                "--json",
                "--output",
                "/output/semgrep.json",
                "--metrics=off",
                "--no-git-ignore",
                "/workspace",
            ),
            workspace_dir=ctx.workspace_dir,
            output_dir=ctx.output_dir,
            extra_ro_mounts=((self.rules_file, "/rules/cybershield-rules.yml"),),
            allow_network=False,
            memory_limit=ctx.settings.worker_memory_limit,
            cpu_limit=ctx.settings.worker_cpu_limit,
            pids_limit=ctx.settings.worker_pids_limit,
            timeout_seconds=ctx.settings.worker_timeout_seconds,
            user="1000:1000",
            read_only_root=True,
            env=(
                ("HOME", "/tmp"),
                ("SEMGREP_SEND_METRICS", "off"),
                ("SEMGREP_ENABLE_VERSION_CHECK", "0"),
                ("PYTHONUTF8", "1"),
            ),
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
                        title="Semgrep scan cancelled",
                        description="Execution was cancelled before Semgrep finished.",
                        recommendation="Re-run the scan if full static coverage is needed.",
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
                        title="Semgrep worker timed out",
                        description=f"Semgrep exceeded timeout of {spec.timeout_seconds}s.",
                        recommendation="Increase WORKER_TIMEOUT_SECONDS or reduce scanned files.",
                    )
                ],
                error_message="Semgrep execution timed out.",
            )

        if exec_res.exit_code not in {0, 1} or not raw_report.exists():
            err_msg = (exec_res.stderr or exec_res.stdout or "Semgrep failed without output.")[:500]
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
                        title="Semgrep scan failed",
                        description=err_msg,
                        recommendation="Ensure semgrep/semgrep image is pulled and check worker logs.",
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
                        title="Semgrep JSON output could not be parsed",
                        description=str(exc)[:500],
                        recommendation="Inspect raw Semgrep report output for truncation.",
                    )
                ],
            )

        # Semgrep sees /workspace/... and /rules/... inside container; strip container prefixes
        for rec in payload.get("results") or []:
            if isinstance(rec, dict):
                if isinstance(rec.get("path"), str):
                    p = rec["path"]
                    if p.startswith("/workspace/"):
                        rec["path"] = p[len("/workspace/") :]
                    elif p == "/workspace":
                        rec["path"] = "."
                if isinstance(rec.get("check_id"), str) and rec["check_id"].startswith("rules."):
                    rec["check_id"] = rec["check_id"][len("rules.") :]

        findings = normalize_semgrep_payload(payload, ctx.workspace_dir)
        return AdapterResult(
            scanner_name=self.name,
            status="completed",
            findings=findings,
            exit_code=exec_res.exit_code,
            container_id=exec_res.container_name,
        )
