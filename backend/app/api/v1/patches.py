"""Patch proposal listing, inspection, explicit approval, rejection, and rollback endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.core.config import Settings, get_settings
from app.core.database import get_db
from app.models.entities import PatchProposal
from app.schemas.common import PatchDecisionRequest, PatchProposalSummary
from app.services.patch_applier import (
    PatchApplicationError,
    approve_and_apply_patch,
    reject_patch_proposal,
    rollback_patch_proposal,
)

router = APIRouter()


def _load_proposal_or_404(db: Session, proposal_id: str) -> PatchProposal:
    row = db.scalar(
        select(PatchProposal)
        .options(selectinload(PatchProposal.approvals))
        .where(PatchProposal.id == proposal_id)
    )
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Patch proposal not found.")
    return row


@router.get("", response_model=list[PatchProposalSummary])
def list_patches(
    scan_id: str | None = Query(default=None),
    proposal_status: str | None = Query(default=None, alias="status"),
    db: Session = Depends(get_db),
) -> list[PatchProposalSummary]:
    """List patch proposals ordered by newest first, optionally filtered by scan or status."""
    stmt = select(PatchProposal).options(selectinload(PatchProposal.approvals))
    if scan_id:
        stmt = stmt.where(PatchProposal.scan_id == scan_id)
    if proposal_status:
        stmt = stmt.where(PatchProposal.status == proposal_status)
    stmt = stmt.order_by(PatchProposal.created_at.desc()).limit(100)
    rows = list(db.scalars(stmt).all())
    return [PatchProposalSummary.model_validate(item) for item in rows]


@router.get("/{proposal_id}", response_model=PatchProposalSummary)
def get_patch(proposal_id: str, db: Session = Depends(get_db)) -> PatchProposalSummary:
    """Return full details and approval history for a single patch proposal."""
    row = _load_proposal_or_404(db, proposal_id)
    return PatchProposalSummary.model_validate(row)


@router.post("/{proposal_id}/approve", response_model=PatchProposalSummary)
def approve_patch(
    proposal_id: str,
    payload: PatchDecisionRequest | None = None,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> PatchProposalSummary:
    """Explicitly approve a pending patch, test in an isolated staging copy, rescan, and keep or roll back."""
    row = _load_proposal_or_404(db, proposal_id)
    body = payload or PatchDecisionRequest()
    try:
        approve_and_apply_patch(
            db,
            row,
            settings,
            reviewer=body.reviewer,
            comment=body.comment,
        )
    except PatchApplicationError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    return PatchProposalSummary.model_validate(_load_proposal_or_404(db, proposal_id))


@router.post("/{proposal_id}/reject", response_model=PatchProposalSummary)
def reject_patch(
    proposal_id: str,
    payload: PatchDecisionRequest | None = None,
    db: Session = Depends(get_db),
) -> PatchProposalSummary:
    """Reject a pending patch proposal without modifying workspace files."""
    row = _load_proposal_or_404(db, proposal_id)
    body = payload or PatchDecisionRequest()
    try:
        reject_patch_proposal(
            db,
            row,
            reviewer=body.reviewer,
            comment=body.comment,
        )
    except PatchApplicationError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    return PatchProposalSummary.model_validate(_load_proposal_or_404(db, proposal_id))


@router.post("/{proposal_id}/rollback", response_model=PatchProposalSummary)
def rollback_patch(
    proposal_id: str,
    payload: PatchDecisionRequest | None = None,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> PatchProposalSummary:
    """Roll back a previously verified/applied patch from its immutable backup snapshot."""
    row = _load_proposal_or_404(db, proposal_id)
    body = payload or PatchDecisionRequest()
    try:
        rollback_patch_proposal(
            db,
            row,
            settings,
            reviewer=body.reviewer,
            reason=body.comment,
        )
    except PatchApplicationError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    return PatchProposalSummary.model_validate(_load_proposal_or_404(db, proposal_id))

