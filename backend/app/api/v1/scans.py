"""Scan lifecycle, findings filtering/sorting, cancellation, and report export endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Response, status
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.core.database import get_db
from app.integrations.registry import get_orchestrator
from app.models.entities import (
    Finding,
    PatchApproval,
    PatchProposal,
    Project,
    Scan,
    ScanCoverage,
    ScanJob,
)
from app.schemas.common import (
    FindingSummary,
    PatchProposalSummary,
    ProjectSummary,
    ScanCoverageSummary,
    ScanCreateRequest,
    ScanDetailResponse,
    ScanJobSummary,
    ScanSummary,
)
from app.services.finding_normalizer import SEVERITY_RANK
from app.services.report_exporter import build_json_report, build_pdf_report
from app.workers.orchestrator import ScanOrchestrator

router = APIRouter()


@router.get("", response_model=list[ScanSummary])
def list_scans(db: Session = Depends(get_db)) -> list[ScanSummary]:
    """Return scans ordered by creation timestamp descending."""
    rows = db.scalars(select(Scan).order_by(Scan.created_at.desc())).all()
    return [ScanSummary.model_validate(row) for row in rows]


@router.post("", response_model=ScanDetailResponse, status_code=status.HTTP_202_ACCEPTED)
def create_scan(
    payload: ScanCreateRequest,
    db: Session = Depends(get_db),
    orchestrator: ScanOrchestrator = Depends(get_orchestrator),
) -> ScanDetailResponse:
    """Queue and dispatch a new asynchronous security scan for a project."""
    try:
        scan = orchestrator.enqueue_scan(
            project_id=payload.project_id,
            scanner_names=payload.scanners,
            scan_mode=payload.scan_mode,
            authorization_confirmed=payload.authorization_confirmed,
            run_async=True,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    project = db.get(Project, scan.project_id)
    jobs = db.scalars(select(ScanJob).where(ScanJob.scan_id == scan.id)).all()
    coverages = db.scalars(select(ScanCoverage).where(ScanCoverage.scan_id == scan.id)).all()
    return ScanDetailResponse(
        scan=ScanSummary.model_validate(scan),
        project=ProjectSummary.model_validate(project) if project else None,
        jobs=[ScanJobSummary.model_validate(j) for j in jobs],
        coverages=[ScanCoverageSummary.model_validate(c) for c in coverages],
    )


@router.get("/{scan_id}", response_model=ScanDetailResponse)
def get_scan(scan_id: str, db: Session = Depends(get_db)) -> ScanDetailResponse:
    """Return current scan status, project metadata, per-scanner jobs, and coverage records."""
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    project = db.get(Project, scan.project_id)
    jobs = db.scalars(select(ScanJob).where(ScanJob.scan_id == scan.id)).all()
    coverages = db.scalars(select(ScanCoverage).where(ScanCoverage.scan_id == scan.id)).all()
    return ScanDetailResponse(
        scan=ScanSummary.model_validate(scan),
        project=ProjectSummary.model_validate(project) if project else None,
        jobs=[ScanJobSummary.model_validate(j) for j in jobs],
        coverages=[ScanCoverageSummary.model_validate(c) for c in coverages],
    )


@router.get("/{scan_id}/findings", response_model=list[FindingSummary])
def get_scan_findings(
    scan_id: str,
    include_meta: bool = False,
    include_suppressed: bool = False,
    severity: str | None = None,
    category: str | None = None,
    scanner_source: str | None = None,
    search: str | None = None,
    sort_by: str = "severity",
    sort_dir: str = "asc",
    db: Session = Depends(get_db),
) -> list[FindingSummary]:
    """Return filtered and sorted normalized findings for a specific scan."""
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")

    stmt = select(Finding).where(Finding.scan_id == scan_id)
    if not include_meta:
        stmt = stmt.where(Finding.is_meta.is_(False))
    if not include_suppressed:
        stmt = stmt.where(Finding.is_suppressed.is_(False))
    if severity:
        stmt = stmt.where(Finding.severity == severity.lower())
    if category:
        stmt = stmt.where(Finding.category == category.lower())

    rows = list(db.scalars(stmt).all())

    if scanner_source:
        src = scanner_source.lower()
        rows = [r for r in rows if src in r.scanner_source.lower()]

    if search and search.strip():
        needle = search.strip().lower()
        rows = [
            r
            for r in rows
            if needle in r.title.lower()
            or needle in r.rule_id.lower()
            or needle in r.description.lower()
            or needle in r.file_path.lower()
        ]

    reverse = sort_dir.lower() == "desc"
    if sort_by == "file_path":
        rows.sort(key=lambda r: (r.file_path.lower(), r.line_number or 0), reverse=reverse)
    elif sort_by == "scanner":
        rows.sort(key=lambda r: (r.scanner_source.lower(), SEVERITY_RANK.get(r.severity, 9)), reverse=reverse)
    elif sort_by == "confidence":
        conf_rank = {"high": 0, "medium": 1, "low": 2}
        rows.sort(key=lambda r: conf_rank.get(r.confidence, 9), reverse=reverse)
    else:
        rows.sort(
            key=lambda r: (SEVERITY_RANK.get(r.severity, 9), r.file_path.lower(), r.line_number or 0),
            reverse=reverse,
        )

    return [FindingSummary.model_validate(r) for r in rows]


@router.get("/{scan_id}/report.json")
def export_scan_report_json(scan_id: str, db: Session = Depends(get_db)) -> JSONResponse:
    """Export a structured JSON security report for a scan."""
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    project = db.get(Project, scan.project_id)
    assert project is not None
    findings = list(db.scalars(select(Finding).where(Finding.scan_id == scan_id)).all())
    coverages = list(db.scalars(select(ScanCoverage).where(ScanCoverage.scan_id == scan_id)).all())
    proposals = list(db.scalars(select(PatchProposal).where(PatchProposal.scan_id == scan_id)).all())
    approvals = list(
        db.scalars(
            select(PatchApproval)
            .join(PatchProposal, PatchApproval.proposal_id == PatchProposal.id)
            .where(PatchProposal.scan_id == scan_id)
        ).all()
    )
    payload = build_json_report(
        project=project,
        scan=scan,
        findings=findings,
        coverages=coverages,
        proposals=proposals,
        approvals=approvals,
    )
    return JSONResponse(
        content=payload,
        headers={"Content-Disposition": f'attachment; filename="cybershield-report-{scan_id[:8]}.json"'},
    )


@router.get("/{scan_id}/report.pdf")
def export_scan_report_pdf(scan_id: str, db: Session = Depends(get_db)) -> Response:
    """Export a PDF security report for a scan."""
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    project = db.get(Project, scan.project_id)
    assert project is not None
    findings = list(db.scalars(select(Finding).where(Finding.scan_id == scan_id)).all())
    coverages = list(db.scalars(select(ScanCoverage).where(ScanCoverage.scan_id == scan_id)).all())
    proposals = list(db.scalars(select(PatchProposal).where(PatchProposal.scan_id == scan_id)).all())
    approvals = list(
        db.scalars(
            select(PatchApproval)
            .join(PatchProposal, PatchApproval.proposal_id == PatchProposal.id)
            .where(PatchProposal.scan_id == scan_id)
        ).all()
    )
    report_data = build_json_report(
        project=project,
        scan=scan,
        findings=findings,
        coverages=coverages,
        proposals=proposals,
        approvals=approvals,
    )
    pdf_bytes = build_pdf_report(report_data)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="cybershield-report-{scan_id[:8]}.pdf"'},
    )


@router.get("/{scan_id}/patches", response_model=list[PatchProposalSummary])
def list_scan_patches(scan_id: str, db: Session = Depends(get_db)) -> list[PatchProposalSummary]:
    """List all patch proposals generated for a scan."""
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    proposals = list(
        db.scalars(
            select(PatchProposal)
            .options(selectinload(PatchProposal.approvals))
            .where(PatchProposal.scan_id == scan_id)
            .order_by(PatchProposal.created_at.desc())
        ).all()
    )
    return [PatchProposalSummary.model_validate(item) for item in proposals]


@router.post("/{scan_id}/cancel", status_code=status.HTTP_200_OK)
def cancel_scan(
    scan_id: str,
    db: Session = Depends(get_db),
    orchestrator: ScanOrchestrator = Depends(get_orchestrator),
) -> dict[str, str]:
    """Request cancellation of a running or queued scan."""
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    signalled = orchestrator.cancel_scan(scan_id)
    return {"status": "cancellation_requested" if signalled else scan.status, "scan_id": scan_id}
