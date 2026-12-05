"""Independent OWASP ZAP DAST adapter using Automation Framework baseline/passive scans."""

from __future__ import annotations

import json
import logging
from urllib.parse import urlparse

from app.integrations.base import AdapterResult, ScanExecutionContext, ScannerAdapter
from app.security.ssrf_guard import UnsafeTargetError, validate_and_resolve_target
from app.services.finding_normalizer import (
    NormalizedFinding,
    compute_fingerprint,
    make_meta_finding,
    map_severity,
    score_confidence,
)
from app.workers.container_runner import (
    ContainerSpec,
    is_docker_available,
    run_isolated_container,
)

logger = logging.getLogger(__name__)

DEFAULT_ZAP_IMAGE = "ghcr.io/zaproxy/zaproxy:stable"


def _build_af_plan_yaml(target_url: str) -> str:
    parsed = urlparse(target_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    # YAML-safe string escaping via json.dumps
    safe_url = json.dumps(target_url)
    safe_scope = json.dumps(f"{origin}.*")
    return (
        "env:\n"
        "  contexts:\n"
        '    - name: "cybershield-scope"\n'
        "      urls:\n"
        f"        - {safe_url}\n"
        "      includePaths:\n"
        f"        - {safe_scope}\n"
        "  parameters:\n"
        "    failOnError: false\n"
        "    failOnWarning: false\n"
        "    progressToStdout: true\n"
        "jobs:\n"
        "  - type: passiveScan-config\n"
        "    parameters:\n"
        "      maxAlertsPerRule: 10\n"
        "      scanOnlyInScope: true\n"
        "  - type: spider\n"
        "    parameters:\n"
        '      context: "cybershield-scope"\n'
        "      maxDuration: 1\n"
        "      maxDepth: 2\n"
        "      maxChildren: 15\n"
        "  - type: passiveScan-wait\n"
        "    parameters:\n"
        "      maxDuration: 1\n"
        "  - type: report\n"
        "    parameters:\n"
        '      template: "traditional-json"\n'
        '      reportDir: "/output"\n'
        '      reportFile: "zap.json"\n'
        '      reportTitle: "CyberShield ZAP Baseline Report"\n'
    )


def normalize_zap_payload(payload: dict, fallback_url: str) -> list[NormalizedFinding]:
    """Normalize OWASP ZAP traditional-json report alerts into NormalizedFinding records."""
    findings: list[NormalizedFinding] = []
    sites = payload.get("site") or []
    if isinstance(sites, dict):
        sites = [sites]

    for site in sites:
        if not isinstance(site, dict):
            continue
        site_name = str(site.get("@name") or fallback_url)
        alerts = site.get("alerts") or []
        for idx, alert in enumerate(alerts):
            if not isinstance(alert, dict):
                continue
            plugin_id = str(alert.get("pluginid") or alert.get("alertRef") or "zap-alert")
            name = str(alert.get("name") or alert.get("alert") or plugin_id)
            desc = str(alert.get("desc") or "").strip()
            solution = str(alert.get("solution") or "Review and harden the flagged HTTP endpoint.").strip()
            cwe_id = str(alert.get("cweid") or "").strip()
            cwe = f"CWE-{cwe_id}" if cwe_id and cwe_id != "-1" else None
            riskcode = alert.get("riskcode")
            confidence_code = str(alert.get("confidence") or "")
            raw_conf = {"3": "high", "2": "medium", "1": "low"}.get(confidence_code, "medium")

            instances = alert.get("instances") or []
            sample_uris = [
                str(inst.get("uri"))
                for inst in instances[:5]
                if isinstance(inst, dict) and inst.get("uri")
            ]
            evidence = "; ".join(sample_uris) if sample_uris else site_name

            fp = compute_fingerprint(
                scanner_source="zap",
                rule_id=plugin_id,
                file_path=sample_uris[0] if sample_uris else site_name,
                line_number=None,
                cwe=cwe,
                category="dast",
            )
            findings.append(
                NormalizedFinding(
                    id=f"zap-{fp[:12]}-{idx}",
                    scanner_source="zap",
                    rule_id=f"ZAP-{plugin_id}",
                    title=name,
                    description=desc,
                    severity=map_severity(riskcode, "zap"),
                    confidence=score_confidence(
                        scanner_source="zap",
                        rule_id=plugin_id,
                        raw_confidence=raw_conf,
                    ),
                    category="dast",
                    cwe=cwe,
                    file_path=sample_uris[0] if sample_uris else site_name,
                    line_number=None,
                    evidence=evidence,
                    remediation_guidance=solution,
                    fingerprint=fp,
                    validation_status="confirmed",
                )
            )
    return findings


class ZapAdapter(ScannerAdapter):
    """Runs OWASP ZAP Automation Framework baseline scan inside an isolated container."""

    name = "zap"
    supported_sources = ("url",)

    def __init__(self, *, image: str = DEFAULT_ZAP_IMAGE) -> None:
        self.image = image

    def run(self, ctx: ScanExecutionContext) -> AdapterResult:
        if not ctx.target_url:
            return AdapterResult(
                scanner_name=self.name,
                status="failed",
                findings=[
                    make_meta_finding(
                        scanner_source=self.name,
                        kind="scan-error",
                        title="Target URL missing for OWASP ZAP",
                        description="No target URL was provided.",
                        recommendation="Provide an authorized URL target.",
                    )
                ],
                error_message="Target URL missing.",
            )

        if not ctx.authorization_confirmed or (
            not ctx.domain_verified and not ctx.settings.controlled_lab_mode
        ):
            return AdapterResult(
                scanner_name=self.name,
                status="skipped",
                findings=[
                    make_meta_finding(
                        scanner_source=self.name,
                        kind="not-configured",
                        title="OWASP ZAP skipped pending explicit domain verification",
                        description=(
                            "ZAP scanning requires explicit authorization confirmation and verified "
                            "domain ownership (or CONTROLLED_LAB_MODE=true for local lab targets)."
                        ),
                        recommendation="Verify domain ownership via meta/file/DNS TXT and re-run.",
                        file_path=ctx.target_url,
                    )
                ],
                error_message="Domain ownership verification required before ZAP execution.",
            )

        allow_lab = ctx.settings.controlled_lab_mode
        try:
            validate_and_resolve_target(ctx.target_url, allow_lab_targets=allow_lab)
        except UnsafeTargetError as exc:
            return AdapterResult(
                scanner_name=self.name,
                status="failed",
                error_message=str(exc),
                findings=[
                    make_meta_finding(
                        scanner_source=self.name,
                        kind="scan-error",
                        title="OWASP ZAP target blocked by SSRF guard",
                        description=str(exc),
                        recommendation="Target must resolve to a non-private, non-metadata address.",
                        file_path=ctx.target_url,
                    )
                ],
            )

        if not ctx.settings.docker_execution_enabled or not is_docker_available():
            return AdapterResult(
                scanner_name=self.name,
                status="skipped",
                findings=[
                    make_meta_finding(
                        scanner_source=self.name,
                        kind="not-installed",
                        title="Docker daemon unavailable for OWASP ZAP worker",
                        description="OWASP ZAP requires Docker isolation; Docker daemon could not be reached.",
                        recommendation="Start Docker Desktop and re-run the scan.",
                        file_path=ctx.target_url,
                    )
                ],
                error_message="Docker daemon unavailable.",
            )

        ctx.output_dir.mkdir(parents=True, exist_ok=True)
        plan_file = ctx.output_dir / "zap-plan.yaml"
        plan_file.write_text(_build_af_plan_yaml(ctx.target_url), encoding="utf-8")
        raw_report = ctx.output_dir / "zap.json"

        # ZAP JVM writes session/plugin state under ~/.ZAP and /tmp; mount /output writable
        # and run non-root UID 1000 with dropped capabilities and no read-only rootfs.
        spec = ContainerSpec(
            image=self.image,
            command=(
                "zap.sh",
                "-cmd",
                "-silent",
                "-autorun",
                "/output/zap-plan.yaml",
            ),
            workspace_dir=None,
            output_dir=ctx.output_dir,
            allow_network=True,
            memory_limit="2g",
            cpu_limit=ctx.settings.worker_cpu_limit,
            pids_limit=256,
            timeout_seconds=max(ctx.settings.worker_timeout_seconds, 180),
            user="1000:1000",
            read_only_root=False,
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
                        title="OWASP ZAP scan cancelled",
                        description="Scan was cancelled before ZAP completed.",
                        recommendation="Re-run the scan for complete DAST results.",
                        file_path=ctx.target_url,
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
                        title="OWASP ZAP worker timed out",
                        description=f"ZAP exceeded timeout of {spec.timeout_seconds}s.",
                        recommendation="Increase WORKER_TIMEOUT_SECONDS.",
                        file_path=ctx.target_url,
                    )
                ],
                error_message="ZAP execution timed out.",
            )

        if not raw_report.exists():
            err_msg = (exec_res.stderr or exec_res.stdout or "ZAP did not produce zap.json.")[:500]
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
                        title="OWASP ZAP scan failed",
                        description=err_msg,
                        recommendation="Check target reachability from Docker and ZAP logs.",
                        file_path=ctx.target_url,
                    )
                ],
            )

        try:
            payload = json.loads(raw_report.read_text(encoding="utf-8", errors="replace"))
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
                        title="OWASP ZAP JSON report invalid",
                        description=str(exc)[:500],
                        recommendation="Inspect raw zap.json output.",
                        file_path=ctx.target_url,
                    )
                ],
            )

        findings = normalize_zap_payload(payload, ctx.target_url)
        return AdapterResult(
            scanner_name=self.name,
            status="completed",
            findings=findings,
            exit_code=exec_res.exit_code,
            container_id=exec_res.container_name,
        )
