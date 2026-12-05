"""Cloudflare audit methodology refinement: source-to-sink tracing, validation states, and suppression."""

from __future__ import annotations

import re
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.entities import AuditLog, Finding, Scan
from app.security.secret_redactor import redact_secrets

ALLOWED_VALIDATION_STATES = frozenset(
    {"confirmed", "needs_validation", "rejected", "unverified", "remediated"}
)
ALLOWED_CONFIDENCE_LEVELS = frozenset({"high", "medium", "low"})

_ENTRYPOINT_PATTERN = re.compile(
    r"^\s*(?:@[\w.]+.*|async\s+def\s+(\w+)|def\s+(\w+)|(?:export\s+)?(?:async\s+)?function\s+(\w+)|(?:app|router)\.(?:get|post|put|patch|delete|use)\s*\([^)]*\)|func\s+(\w+)|(?:public|private|protected)\s+[\w<>\[\]]+\s+(\w+)\s*\()",
)


class AuditRefinementError(RuntimeError):
    """Raised when invalid audit state or confidence transitions are requested."""

    def __init__(self, message: str, *, status_code: int = 422) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def build_source_to_sink_trace(
    *,
    category: str,
    scanner_source: str,
    rule_id: str,
    file_path: str,
    line_number: int | None,
    evidence: str,
    workspace_dir: Path | None = None,
) -> str:
    """Construct a deterministic Entrypoint -> Propagation -> Sink trace string cleanly."""
    clean_evidence = redact_secrets((evidence or "").strip().splitlines()[0] if evidence else rule_id)
    if len(clean_evidence) > 140:
        clean_evidence = clean_evidence[:137] + "..."

    if category == "secret":
        return (
            f"Entrypoint: Hardcoded literal declared in {file_path or 'source'}:{line_number or '?'} "
            "-> Propagation: Tracked file artifact committed to archive "
            f"-> Sink: {scanner_source} rule '{rule_id}' (secret redacted)"
        )

    if category in ("headers", "tls", "cookies", "dns", "cors", "dast"):
        return (
            f"Entrypoint: HTTP/TLS request to {file_path or 'target origin'} "
            f"-> Propagation: Server response / header / cookie / CORS pipeline "
            f"-> Sink: {clean_evidence or rule_id}"
        )

    if category in ("sca", "iac", "misconfiguration") and workspace_dir is None:
        return (
            f"Entrypoint: Manifest or IaC spec ({file_path or 'artifact'}:{line_number or '?'}) "
            "-> Propagation: Runtime dependency or container configuration "
            f"-> Sink: {clean_evidence or rule_id}"
        )

    if workspace_dir is not None and file_path:
        ws_root = workspace_dir.resolve()
        candidate = ws_root / file_path.replace("\\", "/").lstrip("/")
        if not candidate.is_symlink():
            try:
                resolved = candidate.resolve()
                resolved.relative_to(ws_root)
                if resolved.is_file() and resolved.stat().st_size <= 262_144:
                    lines = resolved.read_text(encoding="utf-8", errors="replace").splitlines()
                    if line_number and 1 <= line_number <= len(lines):
                        idx = line_number - 1
                        entrypoint = f"{file_path}:top-level"
                        entry_line = max(0, idx - 30)
                        for look in range(idx, max(-1, idx - 35), -1):
                            line_txt = lines[look]
                            m = _ENTRYPOINT_PATTERN.match(line_txt)
                            if m:
                                fn = next((g for g in m.groups() if g), None)
                                sig = redact_secrets(line_txt.strip())[:80]
                                entrypoint = f"{fn or sig} ({file_path}:{look + 1})"
                                entry_line = look
                                break

                        prop_vars: list[str] = []
                        for step in range(entry_line, idx):
                            stmt = lines[step].strip()
                            if "=" in stmt and not stmt.startswith(("#", "//")):
                                lhs = stmt.split("=", 1)[0].strip().split()[-1]
                                if lhs.isidentifier() and lhs not in prop_vars:
                                    prop_vars.append(lhs)
                                if len(prop_vars) >= 3:
                                    break
                        prop_desc = (
                            f"local flow via {', '.join(prop_vars)}"
                            if prop_vars
                            else f"direct dataflow across lines {entry_line + 1}..{line_number}"
                        )
                        sink_line = redact_secrets(lines[idx].strip())[:140]
                        return (
                            f"Entrypoint: {entrypoint} "
                            f"-> Propagation: {prop_desc} "
                            f"-> Sink: {sink_line or clean_evidence} ({file_path}:{line_number})"
                        )
            except (OSError, ValueError):
                pass

    return (
        f"Entrypoint: {file_path or 'target'}:{line_number or '?'} "
        "-> Propagation: Static rule pattern match "
        f"-> Sink: {clean_evidence or rule_id}"
    )


def recalculate_scan_counts(db: Session, scan: Scan) -> None:
    """Recompute Scan severity totals excluding meta findings and suppressed false positives."""
    active_findings = list(
        db.scalars(
            select(Finding).where(
                Finding.scan_id == scan.id,
                Finding.is_meta.is_(False),
                Finding.is_suppressed.is_(False),
            )
        ).all()
    )
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0}
    for f in active_findings:
        if f.severity in counts:
            counts[f.severity] += 1
    scan.total_findings = sum(counts.values())
    scan.critical_count = counts["critical"]
    scan.high_count = counts["high"]
    scan.medium_count = counts["medium"]
    scan.low_count = counts["low"]
    scan.info_count = counts["informational"]


def update_finding_audit_state(
    db: Session,
    finding: Finding,
    *,
    validation_status: str | None = None,
    confidence: str | None = None,
    is_suppressed: bool | None = None,
    suppression_reason: str | None = None,
    reviewer: str = "local-operator",
) -> Finding:
    """Apply Cloudflare audit validation state, confidence adjustment, and FP suppression cleanly."""
    if validation_status is not None:
        vs = validation_status.strip().lower()
        if vs not in ALLOWED_VALIDATION_STATES:
            raise AuditRefinementError(
                f"Unsupported validation_status '{validation_status}'. Allowed: {', '.join(sorted(ALLOWED_VALIDATION_STATES))}."
            )
        finding.validation_status = vs
        if vs == "rejected" and is_suppressed is None:
            finding.is_suppressed = True
        elif vs in ("confirmed", "needs_validation", "unverified") and is_suppressed is None:
            finding.is_suppressed = False

    if confidence is not None:
        conf = confidence.strip().lower()
        if conf not in ALLOWED_CONFIDENCE_LEVELS:
            raise AuditRefinementError(
                f"Unsupported confidence '{confidence}'. Allowed: {', '.join(sorted(ALLOWED_CONFIDENCE_LEVELS))}."
            )
        finding.confidence = conf

    if is_suppressed is not None:
        finding.is_suppressed = bool(is_suppressed)
        if is_suppressed and validation_status is None and finding.validation_status != "rejected":
            finding.validation_status = "rejected"

    if suppression_reason is not None:
        finding.suppression_reason = redact_secrets(suppression_reason.strip())[:1000]

    db.flush()
    scan = db.get(Scan, finding.scan_id)
    if scan is not None:
        recalculate_scan_counts(db, scan)

    db.add(
        AuditLog(
            event_type="finding.audit_state_updated",
            actor=reviewer or "local-operator",
            project_id=scan.project_id if scan else None,
            scan_id=finding.scan_id,
            summary=f"Updated audit state for {finding.rule_id} -> {finding.validation_status} ({finding.confidence}, suppressed={finding.is_suppressed})",
            details={
                "finding_id": finding.id,
                "validation_status": finding.validation_status,
                "confidence": finding.confidence,
                "is_suppressed": finding.is_suppressed,
                "suppression_reason": finding.suppression_reason,
            },
        )
    )
    db.commit()
    db.refresh(finding)
    return finding
