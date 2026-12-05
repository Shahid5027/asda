"""Modular Strix autonomous pentesting adapter stub (strictly disabled until full safety gates exist)."""

from __future__ import annotations

from app.core.config import Settings
from app.core.exceptions import CyberShieldError
from app.integrations.base import AdapterResult, ScanExecutionContext, ScannerAdapter
from app.schemas.common import StrixSafetyGate, StrixStatusResponse
from app.security.ssrf_guard import validate_and_resolve_target
from app.services.finding_normalizer import make_meta_finding

_EGRESS_BLOCK_REASON = (
    "Dedicated network-egress allowlist firewall/proxy sidecar isolating pentesting traffic from host LAN, "
    "cloud metadata, and unrelated hosts is not yet provisioned in this runtime."
)


def evaluate_strix_readiness(
    settings: Settings,
    *,
    authorization_confirmed: bool = False,
    domain_verified: bool = False,
    target_url: str | None = None,
) -> StrixStatusResponse:
    """Evaluate all 9 mandatory safety gates required before autonomous Strix pentesting may execute."""
    scope_ok = False
    scope_detail = "No live target URL inspected."
    if target_url:
        try:
            validated = validate_and_resolve_target(target_url, allow_lab_targets=False)
            scope_ok = True
            scope_detail = f"Validated strict external single-host scope: {validated.url} ({validated.pinned_ip})"
        except CyberShieldError as exc:
            scope_detail = f"Target scope rejected: {exc.message}"
    elif authorization_confirmed and domain_verified:
        scope_detail = "Target URL pending explicit strict single-host validation."

    gates = [
        StrixSafetyGate(
            control="feature_flag_enabled",
            satisfied=bool(settings.strix_enabled),
            detail="STRIX_ENABLED=true required" if not settings.strix_enabled else "STRIX_ENABLED=true set",
        ),
        StrixSafetyGate(
            control="explicit_user_authorization",
            satisfied=bool(authorization_confirmed),
            detail="Explicit operator authorization confirmation required per scan.",
        ),
        StrixSafetyGate(
            control="target_ownership_verified",
            satisfied=bool(domain_verified),
            detail="Verified domain ownership challenge required before active testing.",
        ),
        StrixSafetyGate(
            control="strict_single_host_scope",
            satisfied=scope_ok,
            detail=scope_detail,
        ),
        StrixSafetyGate(
            control="dedicated_isolated_container",
            satisfied=bool(settings.docker_execution_enabled),
            detail=(
                "Docker worker runtime enabled (--cap-drop=ALL, non-root)"
                if settings.docker_execution_enabled
                else "Docker execution runtime disabled."
            ),
        ),
        StrixSafetyGate(
            control="restricted_network_egress_proxy",
            satisfied=False,
            detail=_EGRESS_BLOCK_REASON,
        ),
        StrixSafetyGate(
            control="restricted_capabilities",
            satisfied=True,
            detail="Worker runner enforces --cap-drop=ALL and --security-opt=no-new-privileges:true.",
        ),
        StrixSafetyGate(
            control="cpu_memory_execution_limits",
            satisfied=True,
            detail=(
                f"Configured limits: mem={settings.worker_memory_limit}, "
                f"cpu={settings.worker_cpu_limit}, pids={settings.worker_pids_limit}, "
                f"timeout={settings.worker_timeout_seconds}s"
            ),
        ),
        StrixSafetyGate(
            control="immutable_action_audit_log",
            satisfied=True,
            detail="All scan and adapter actions persist to immutable AuditLog records.",
        ),
    ]

    all_passed = all(g.satisfied for g in gates)
    unmet = [g.control for g in gates if not g.satisfied]
    summary = (
        "All Strix safety gates satisfied."
        if all_passed
        else f"Strix remains disabled by safety policy. Unmet controls: {', '.join(unmet)}."
    )
    return StrixStatusResponse(
        enabled=bool(settings.strix_enabled and all_passed),
        safe_to_enable=all_passed,
        summary=summary,
        gates=gates,
    )


class StrixAdapter(ScannerAdapter):
    """Safety-gated modular Strix adapter stub that refuses unrestricted autonomous pentesting."""

    name = "strix"
    supported_sources = ("url",)
    opt_in_only = True

    def run(self, ctx: ScanExecutionContext) -> AdapterResult:
        readiness = evaluate_strix_readiness(
            ctx.settings,
            authorization_confirmed=ctx.authorization_confirmed,
            domain_verified=ctx.domain_verified,
            target_url=ctx.target_url,
        )
        # Always refuse execution unless every mandatory safety gate passes
        return AdapterResult(
            scanner_name=self.name,
            status="skipped",
            findings=[
                make_meta_finding(
                    scanner_source=self.name,
                    kind="disabled",
                    title="Strix autonomous pentesting disabled by safety policy",
                    description=readiness.summary,
                    recommendation=(
                        "Keep STRIX_ENABLED=false until dedicated egress-allowlist firewall isolation "
                        "and verified per-target authorization gates are provisioned."
                    ),
                )
            ],
            error_message=readiness.summary,
        )
