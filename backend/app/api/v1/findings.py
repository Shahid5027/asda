"""Finding-level endpoints (AI vulnerability explanation)."""

from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.core.config import Settings, get_settings
from app.core.database import get_db
from app.integrations.openrouter_client import AiServiceError
from app.models.entities import AuditLog, Finding, PatchProposal, Project, Scan
from app.schemas.common import FindingAuditUpdateRequest, FindingSummary, PatchProposalSummary
from app.services.ai_explainer import generate_finding_explanation
from app.services.audit_refinement import (
    AuditRefinementError,
    build_source_to_sink_trace,
    update_finding_audit_state,
)
from app.services.patch_generator import PatchGenerationError, generate_patch_proposal

router = APIRouter()


@router.post("/{finding_id}/explain", response_model=FindingSummary)
def explain_finding(
    finding_id: str,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> FindingSummary:
    """Generate and persist a sanitized OpenRouter AI explanation for a finding."""
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")

    scan = db.get(Scan, finding.scan_id)
    project = db.get(Project, scan.project_id) if scan else None

    try:
        explanation = generate_finding_explanation(
            finding=finding,
            project=project,
            settings=settings,
        )
    except AiServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc

    finding.ai_explanation = explanation
    db.add(
        AuditLog(
            event_type="finding.ai_explained",
            project_id=project.id if project else None,
            scan_id=finding.scan_id,
            summary=f"Generated AI explanation for finding {finding.rule_id}",
            details={"finding_id": finding.id, "model": explanation.get("model")},
        )
    )
    db.commit()
    db.refresh(finding)
    return FindingSummary.model_validate(finding)


@router.post(
    "/{finding_id}/propose-patch",
    response_model=PatchProposalSummary,
    status_code=status.HTTP_201_CREATED,
)
def propose_finding_patch(
    finding_id: str,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> PatchProposalSummary:
    """Generate a strictly non-destructive AI remediation patch proposal for a finding."""
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")

    scan = db.get(Scan, finding.scan_id)
    project = db.get(Project, scan.project_id) if scan else None

    try:
        generated = generate_patch_proposal(
            finding=finding,
            project=project,
            settings=settings,
        )
    except AiServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    except PatchGenerationError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc

    proposal = PatchProposal(
        scan_id=finding.scan_id,
        finding_id=finding.id,
        file_path=generated.file_path,
        original_code=generated.original_code,
        proposed_code=generated.proposed_code,
        unified_diff=generated.unified_diff,
        explanation=generated.explanation,
        side_effects=generated.side_effects,
        confidence=generated.confidence,
        limitations=generated.limitations,
        status="pending",
    )
    db.add(proposal)
    db.flush()
    db.add(
        AuditLog(
            event_type="patch.proposed",
            project_id=project.id if project else None,
            scan_id=finding.scan_id,
            proposal_id=proposal.id,
            summary=f"Proposed patch for {generated.file_path} ({finding.rule_id})",
            details={"finding_id": finding.id, "file_path": generated.file_path, "model": generated.model},
        )
    )
    db.commit()

    loaded = db.scalar(
        select(PatchProposal)
        .options(selectinload(PatchProposal.approvals))
        .where(PatchProposal.id == proposal.id)
    )
    assert loaded is not None
    return PatchProposalSummary.model_validate(loaded)


@router.get("/{finding_id}/patches", response_model=list[PatchProposalSummary])
def list_finding_patches(
    finding_id: str,
    db: Session = Depends(get_db),
) -> list[PatchProposalSummary]:
    """List patch proposals associated with a finding."""
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")
    proposals = list(
        db.scalars(
            select(PatchProposal)
            .options(selectinload(PatchProposal.approvals))
            .where(PatchProposal.finding_id == finding_id)
            .order_by(PatchProposal.created_at.desc())
        ).all()
    )
    return [PatchProposalSummary.model_validate(item) for item in proposals]


@router.patch("/{finding_id}/audit-state", response_model=FindingSummary)
def patch_finding_audit_state(
    finding_id: str,
    payload: FindingAuditUpdateRequest,
    db: Session = Depends(get_db),
) -> FindingSummary:
    """Update validation state (confirmed/needs_validation/rejected), confidence, or false-positive suppression."""
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")
    try:
        updated = update_finding_audit_state(
            db,
            finding,
            validation_status=payload.validation_status,
            confidence=payload.confidence,
            is_suppressed=payload.is_suppressed,
            suppression_reason=payload.suppression_reason,
            reviewer=payload.reviewer,
        )
    except AuditRefinementError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    return FindingSummary.model_validate(updated)


@router.post("/{finding_id}/trace", response_model=FindingSummary)
def refresh_finding_trace(
    finding_id: str,
    db: Session = Depends(get_db),
) -> FindingSummary:
    """Compute or refresh deterministic Entrypoint -> Propagation -> Sink trace for a finding."""
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")
    scan = db.get(Scan, finding.scan_id)
    project = db.get(Project, scan.project_id) if scan else None
    ws_dir = Path(project.workspace_path) if project and project.workspace_path else None
    finding.source_to_sink_trace = build_source_to_sink_trace(
        category=finding.category,
        scanner_source=finding.scanner_source,
        rule_id=finding.rule_id,
        file_path=finding.file_path,
        line_number=finding.line_number,
        evidence=finding.evidence,
        workspace_dir=ws_dir,
    )
    db.commit()
    db.refresh(finding)
    return FindingSummary.model_validate(finding)
