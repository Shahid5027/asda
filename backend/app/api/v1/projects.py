"""Project upload and management endpoints."""

from __future__ import annotations

import os
import re
import uuid
from pathlib import Path

from urllib.parse import urlparse

from fastapi import APIRouter, Depends, File, Form, HTTPException, Response, UploadFile, status
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.core.config import Settings, get_settings
from app.core.database import get_db
from app.core.exceptions import CyberShieldError
from app.models.entities import AuditLog, Finding, PatchProposal, Project, Scan
from app.schemas.common import (
    DomainVerifyRequest,
    DomainVerifyResponse,
    ProjectSummary,
    ProjectUploadResponse,
    ProjectUrlCreateRequest,
    ProjectUrlCreateResponse,
)
from app.security.domain_verification import (
    generate_verification_token,
    verify_domain_ownership,
)
from app.security.ssrf_guard import validate_and_resolve_target
from app.security.zip_extractor import (
    ExtractionLimits,
    UnsafeArchiveError,
    compute_file_sha256,
    ensure_safe_workspace_delete,
    safe_extract_zip,
)
from app.services.project_exporter import ProjectExportError, build_remediation_summary, export_secured_project_zip
from app.services.stack_detector import detect_technology_stack

router = APIRouter()

_CHUNK_SIZE = 64 * 1024
_FILENAME_CLEAN_RE = re.compile(r"[^A-Za-z0-9._-]+")


def _sanitize_archive_name(raw_filename: str | None) -> str:
    base = os.path.basename(raw_filename or "project.zip")
    cleaned = _FILENAME_CLEAN_RE.sub("_", base).strip("._") or "project.zip"
    if not cleaned.lower().endswith(".zip"):
        cleaned = f"{cleaned}.zip"
    return cleaned[:200]


@router.get("", response_model=list[ProjectSummary])
def list_projects(db: Session = Depends(get_db)) -> list[ProjectSummary]:
    """Return projects ordered by creation timestamp descending."""
    rows = db.scalars(select(Project).order_by(Project.created_at.desc())).all()
    return [ProjectSummary.model_validate(row) for row in rows]


@router.get("/{project_id}", response_model=ProjectSummary)
def get_project(project_id: str, db: Session = Depends(get_db)) -> ProjectSummary:
    """Return details for one project by ID."""
    row = db.get(Project, project_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found.")
    return ProjectSummary.model_validate(row)


@router.post("/upload", response_model=ProjectUploadResponse, status_code=status.HTTP_201_CREATED)
async def upload_project_zip(
    file: UploadFile = File(...),
    name: str | None = Form(default=None),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> ProjectUploadResponse:
    """Validate, store, and safely extract an uploaded ZIP archive without executing code."""
    filename = file.filename or ""
    if not filename.lower().endswith(".zip"):
        raise UnsafeArchiveError("Only .zip archives are accepted.")

    project_id = str(uuid.uuid4())
    safe_filename = _sanitize_archive_name(filename)
    project_name = (name or Path(safe_filename).stem or f"project-{project_id[:8]}").strip()[:200]

    project_root = (settings.storage_root / "projects" / project_id).resolve()
    upload_path = project_root / "upload.zip"
    workspace_dir = project_root / "workspace"
    project_root.mkdir(parents=True, exist_ok=True)

    limits = ExtractionLimits(
        max_upload_bytes=settings.max_upload_bytes,
        max_extracted_bytes=settings.max_extracted_bytes,
        max_archive_files=settings.max_archive_files,
        max_compression_ratio=settings.max_compression_ratio,
        max_single_file_bytes=settings.max_single_file_bytes,
    )

    written = 0
    try:
        with open(upload_path, "wb") as dst:
            while True:
                chunk = await file.read(_CHUNK_SIZE)
                if not chunk:
                    break
                written += len(chunk)
                if written > limits.max_upload_bytes:
                    raise CyberShieldError(
                        f"Uploaded archive exceeds maximum size of {limits.max_upload_bytes} bytes.",
                        status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                        error_code="upload_too_large",
                    )
                dst.write(chunk)

        if written == 0:
            raise UnsafeArchiveError("Uploaded file is empty.")

        archive_sha256 = compute_file_sha256(upload_path)
        extraction = safe_extract_zip(upload_path, workspace_dir, limits)
    except Exception:
        ensure_safe_workspace_delete(project_root, settings.storage_root)
        raise
    finally:
        await file.close()

    detected_stack = detect_technology_stack(extraction.workspace_path)

    project = Project(
        id=project_id,
        name=project_name,
        source_type="zip",
        archive_filename=safe_filename,
        archive_sha256=archive_sha256,
        workspace_path=str(extraction.workspace_path),
        detected_stack=detected_stack,
    )
    db.add(project)
    db.flush()

    db.add(
        AuditLog(
            event_type="project.zip_uploaded",
            project_id=project.id,
            summary=f"Uploaded and safely extracted ZIP archive {safe_filename}",
            details={
                "archive_filename": safe_filename,
                "archive_sha256": archive_sha256,
                "upload_bytes": written,
                "extracted_files": extraction.extracted_files,
                "total_extracted_bytes": extraction.total_extracted_bytes,
                "detected_languages": detected_stack.get("languages", []),
            },
        )
    )
    db.commit()
    db.refresh(project)

    return ProjectUploadResponse(
        project=ProjectSummary.model_validate(project),
        extracted_files=extraction.extracted_files,
        total_extracted_bytes=extraction.total_extracted_bytes,
        sample_paths=list(extraction.extracted_paths[:20]),
    )


@router.post("/url", response_model=ProjectUrlCreateResponse, status_code=status.HTTP_201_CREATED)
def register_url_project(
    payload: ProjectUrlCreateRequest,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> ProjectUrlCreateResponse:
    """Register an authorized live website target after SSRF & DNS validation."""
    if not payload.authorization_confirmed:
        raise CyberShieldError(
            "Explicit authorization confirmation is required before registering a live website target.",
            status_code=status.HTTP_400_BAD_REQUEST,
            error_code="authorization_required",
        )

    validated = validate_and_resolve_target(
        payload.url,
        allow_lab_targets=settings.controlled_lab_mode,
    )
    token = generate_verification_token()
    parsed = urlparse(validated.url)
    project_name = (payload.name or parsed.netloc or "live-site").strip()[:200]
    project_id = str(uuid.uuid4())

    project = Project(
        id=project_id,
        name=project_name,
        source_type="url",
        target_url=validated.url,
        detected_stack={"web_target": True, "scheme": validated.scheme},
        domain_verified=False,
        verification_token=token,
    )
    db.add(project)
    db.flush()

    db.add(
        AuditLog(
            event_type="project.url_registered",
            project_id=project.id,
            summary=f"Registered authorized live target {validated.url}",
            details={
                "target_url": validated.url,
                "pinned_ip": validated.pinned_ip,
                "controlled_lab_mode": settings.controlled_lab_mode,
            },
        )
    )
    db.commit()
    db.refresh(project)

    return ProjectUrlCreateResponse(
        project=ProjectSummary.model_validate(project),
        verification_token=token,
        instructions={
            "meta": {
                "title": "Add HTML meta tag on homepage",
                "snippet": f'<meta name="cybershield-verify" content="{token}">',
            },
            "file": {
                "title": "Publish verification file",
                "path": "/.well-known/cybershield-verify.txt",
                "content": token,
            },
            "dns": {
                "title": "Add DNS TXT record",
                "record_name": f"_cybershield-verify.{validated.hostname}",
                "record_value": token,
            },
        },
    )


@router.post("/{project_id}/verify-domain", response_model=DomainVerifyResponse)
def verify_project_domain(
    project_id: str,
    payload: DomainVerifyRequest,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> DomainVerifyResponse:
    """Verify domain ownership for a live URL project via meta, well-known file, or DNS TXT."""
    project = db.get(Project, project_id)
    if project is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found.")
    if project.source_type != "url" or not project.target_url or not project.verification_token:
        raise CyberShieldError(
            "Domain verification applies only to registered URL projects.",
            status_code=status.HTTP_400_BAD_REQUEST,
            error_code="invalid_project_type",
        )

    result = verify_domain_ownership(
        project.target_url,
        project.verification_token,
        payload.method,
        allow_lab_targets=settings.controlled_lab_mode,
    )
    if result.ok:
        project.domain_verified = True

    db.add(
        AuditLog(
            event_type="project.domain_verification",
            project_id=project.id,
            summary=f"Domain verification ({payload.method}) -> {result.ok}",
            details={"method": payload.method, "ok": result.ok, "reason": result.reason},
        )
    )
    db.commit()
    db.refresh(project)

    return DomainVerifyResponse(
        verified=result.ok,
        method=result.method,
        reason=result.reason,
        project=ProjectSummary.model_validate(project),
    )


@router.post("/{project_id}/detect-stack", response_model=ProjectSummary)
def redetect_project_stack(project_id: str, db: Session = Depends(get_db)) -> ProjectSummary:
    """Re-run static technology stack detection on an existing project workspace."""
    project = db.get(Project, project_id)
    if project is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found.")
    if not project.workspace_path:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Project does not have an extracted local workspace.",
        )

    detected_stack = detect_technology_stack(Path(project.workspace_path))
    project.detected_stack = detected_stack
    db.add(
        AuditLog(
            event_type="project.stack_detected",
            project_id=project.id,
            summary=f"Detected stack for {project.name}",
            details=detected_stack,
        )
    )
    db.commit()
    db.refresh(project)
    return ProjectSummary.model_validate(project)


@router.delete("/{project_id}", status_code=status.HTTP_200_OK)
def delete_project(
    project_id: str,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict[str, str]:
    """Delete a project, its database records, and its isolated workspace."""
    project = db.get(Project, project_id)
    if project is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found.")

    project_dir = settings.storage_root / "projects" / project.id
    if project_dir.exists():
        ensure_safe_workspace_delete(project_dir, settings.storage_root)

    db.add(
        AuditLog(
            event_type="project.deleted",
            project_id=project.id,
            summary=f"Deleted project {project.name}",
            details={"source_type": project.source_type},
        )
    )
    db.delete(project)
    db.commit()
    return {"status": "deleted", "project_id": project_id}


def _collect_project_audit_data(db: Session, project_id: str) -> tuple[list[Scan], list[PatchProposal], list[Finding]]:
    scans = list(db.scalars(select(Scan).where(Scan.project_id == project_id)).all())
    scan_ids = [s.id for s in scans]
    if not scan_ids:
        return scans, [], []
    proposals = list(
        db.scalars(
            select(PatchProposal)
            .options(selectinload(PatchProposal.approvals))
            .where(PatchProposal.scan_id.in_(scan_ids))
            .order_by(PatchProposal.created_at.desc())
        ).all()
    )
    findings = list(db.scalars(select(Finding).where(Finding.scan_id.in_(scan_ids))).all())
    return scans, proposals, findings


@router.get("/{project_id}/remediation-summary")
def get_project_remediation_summary(
    project_id: str,
    db: Session = Depends(get_db),
) -> dict:
    """Return structured scan + patch remediation summary JSON for a project."""
    project = db.get(Project, project_id)
    if project is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found.")
    scans, proposals, findings = _collect_project_audit_data(db, project_id)
    return build_remediation_summary(
        project=project,
        scans=scans,
        proposals=proposals,
        findings=findings,
    )


@router.get("/{project_id}/export.zip")
def export_project_zip(
    project_id: str,
    db: Session = Depends(get_db),
) -> Response:
    """Export a sanitized secured project ZIP containing verified remediations and summary reports."""
    project = db.get(Project, project_id)
    if project is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found.")

    scans, proposals, findings = _collect_project_audit_data(db, project_id)
    try:
        zip_bytes, summary = export_secured_project_zip(
            project=project,
            scans=scans,
            proposals=proposals,
            findings=findings,
        )
    except ProjectExportError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc

    db.add(
        AuditLog(
            event_type="project.exported_zip",
            project_id=project.id,
            summary=f"Exported secured project archive for {project.name}",
            details={
                "exported_files": summary["export_manifest"]["exported_file_count"],
                "excluded_files": summary["export_manifest"]["excluded_file_count"],
                "verified_patches": summary["patch_summary"]["applied_and_verified_count"],
            },
        )
    )
    db.commit()

    safe_slug = _FILENAME_CLEAN_RE.sub("_", project.name or "project").strip("_") or "project"
    return Response(
        content=zip_bytes,
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{safe_slug}-secured.zip"'},
    )
