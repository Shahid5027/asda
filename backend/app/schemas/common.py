"""Common health, system status, project, and scan schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict


class HealthResponse(BaseModel):
    status: str
    service: str
    version: str
    environment: str
    database: str
    timestamp: datetime


class SystemStatusResponse(BaseModel):
    app_name: str
    version: str
    environment: str
    ai_configured: bool
    ai_model: str
    docker_execution_enabled: bool
    controlled_lab_mode: bool
    max_upload_bytes: int
    strix_enabled: bool


class ProjectSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    source_type: str
    target_url: str | None = None
    archive_filename: str | None = None
    archive_sha256: str | None = None
    detected_stack: dict[str, Any]
    domain_verified: bool
    created_at: datetime
    updated_at: datetime


class ProjectUploadResponse(BaseModel):
    project: ProjectSummary
    extracted_files: int
    total_extracted_bytes: int
    sample_paths: list[str]


class ProjectUrlCreateRequest(BaseModel):
    url: str
    name: str | None = None
    authorization_confirmed: bool = False


class ProjectUrlCreateResponse(BaseModel):
    project: ProjectSummary
    verification_token: str
    instructions: dict[str, dict[str, str]]


class DomainVerifyRequest(BaseModel):
    method: str  # "meta" | "file" | "dns"


class DomainVerifyResponse(BaseModel):
    verified: bool
    method: str
    reason: str
    project: ProjectSummary


class ScanSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    project_id: str
    status: str
    scan_mode: str
    target_url: str | None = None
    total_findings: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    info_count: int
    error_message: str | None = None
    started_at: datetime | None = None
    completed_at: datetime | None = None
    created_at: datetime


class ScanJobSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    scanner_name: str
    status: str
    progress_pct: int
    container_id: str | None = None
    exit_code: int | None = None
    error_message: str | None = None
    started_at: datetime | None = None
    finished_at: datetime | None = None


class ScanCoverageSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    scanner_name: str
    status: str
    detail: str
    meta_finding_ids: list[str]
    recorded_at: datetime


class ScanCreateRequest(BaseModel):
    project_id: str
    scanners: list[str] | None = None
    scan_mode: str = "standard"
    authorization_confirmed: bool = False


class FindingSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    scan_id: str
    fingerprint: str
    scanner_source: str
    rule_id: str
    title: str
    description: str
    severity: str
    confidence: str
    category: str
    cwe: str | None = None
    owasp: str | None = None
    file_path: str
    line_number: int | None = None
    evidence: str
    remediation_guidance: str
    references: list[str]
    validation_status: str
    source_to_sink_trace: str | None = None
    suppression_reason: str | None = None
    ai_explanation: dict[str, Any] | None = None
    is_meta: bool
    is_suppressed: bool
    detected_at: datetime


class ScanDetailResponse(BaseModel):
    scan: ScanSummary
    project: ProjectSummary | None = None
    jobs: list[ScanJobSummary]
    coverages: list[ScanCoverageSummary]


class PatchApprovalSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    proposal_id: str
    decision: str
    reviewer: str
    comment: str
    before_hash: str | None = None
    after_hash: str | None = None
    validation_status: str
    validation_output: str
    rollback_performed: bool
    decided_at: datetime
    applied_at: datetime | None = None


class PatchDecisionRequest(BaseModel):
    reviewer: str = "local-operator"
    comment: str = ""


class FindingAuditUpdateRequest(BaseModel):
    validation_status: str | None = None
    confidence: str | None = None
    is_suppressed: bool | None = None
    suppression_reason: str | None = None
    reviewer: str = "local-operator"


class StrixSafetyGate(BaseModel):
    control: str
    satisfied: bool
    detail: str


class StrixStatusResponse(BaseModel):
    enabled: bool
    safe_to_enable: bool
    summary: str
    gates: list[StrixSafetyGate]


class PatchProposalSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    scan_id: str
    finding_id: str
    file_path: str
    original_code: str
    proposed_code: str
    unified_diff: str
    explanation: str
    side_effects: str
    confidence: str
    limitations: str
    status: str
    created_at: datetime
    updated_at: datetime
    approvals: list[PatchApprovalSummary] = []
