"""JSON and PDF security report generation from persisted database scan records."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fpdf import FPDF

from app.models.entities import Finding, PatchApproval, PatchProposal, Project, Scan, ScanCoverage
from app.security.secret_redactor import redact_secrets
from app.services.finding_normalizer import SEVERITY_RANK


def build_json_report(
    *,
    project: Project,
    scan: Scan,
    findings: list[Finding],
    coverages: list[ScanCoverage],
    proposals: list[PatchProposal] | None = None,
    approvals: list[PatchApproval] | None = None,
) -> dict[str, Any]:
    """Assemble a complete structured JSON report strictly from persisted records."""
    ordered_findings = sorted(
        [f for f in findings if not f.is_meta],
        key=lambda f: (SEVERITY_RANK.get(f.severity, 9), f.file_path, f.line_number or 0),
    )

    categories: dict[str, int] = {}
    for f in ordered_findings:
        categories[f.category] = categories.get(f.category, 0) + 1

    return {
        "report_version": "1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "project": {
            "id": project.id,
            "name": project.name,
            "source_type": project.source_type,
            "target_url": project.target_url,
            "archive_filename": project.archive_filename,
            "archive_sha256": project.archive_sha256,
            "domain_verified": project.domain_verified,
            "detected_stack": project.detected_stack or {},
        },
        "scan": {
            "id": scan.id,
            "status": scan.status,
            "scan_mode": scan.scan_mode,
            "started_at": scan.started_at.isoformat() if scan.started_at else None,
            "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
            "created_at": scan.created_at.isoformat(),
            "severity_distribution": {
                "critical": scan.critical_count,
                "high": scan.high_count,
                "medium": scan.medium_count,
                "low": scan.low_count,
                "informational": scan.info_count,
            },
            "total_findings": scan.total_findings,
            "categories": categories,
        },
        "scanner_coverage": [
            {
                "scanner_name": c.scanner_name,
                "status": c.status,
                "detail": c.detail,
                "meta_finding_ids": list(c.meta_finding_ids or []),
            }
            for c in coverages
        ],
        "findings": [
            {
                "id": f.id,
                "fingerprint": f.fingerprint,
                "scanner_source": f.scanner_source,
                "rule_id": f.rule_id,
                "title": redact_secrets(f.title),
                "description": redact_secrets(f.description),
                "severity": f.severity,
                "confidence": f.confidence,
                "category": f.category,
                "cwe": f.cwe,
                "owasp": f.owasp,
                "file_path": f.file_path,
                "line_number": f.line_number,
                "evidence": redact_secrets(f.evidence),
                "remediation_guidance": redact_secrets(f.remediation_guidance),
                "references": list(f.references or []),
                "validation_status": f.validation_status,
                "ai_explanation": f.ai_explanation,
                "detected_at": f.detected_at.isoformat(),
            }
            for f in ordered_findings
        ],
        "remediation_summary": {
            "total_proposals": len(proposals or []),
            "verified_patches": sum(1 for p in (proposals or []) if p.status == "verified"),
            "rolled_back": sum(1 for a in (approvals or []) if a.rollback_performed),
            "proposals": [
                {
                    "id": p.id,
                    "finding_id": p.finding_id,
                    "file_path": p.file_path,
                    "status": p.status,
                    "explanation": redact_secrets(p.explanation),
                }
                for p in (proposals or [])
            ],
        },
    }


def _pdf_safe(text: str, max_len: int = 800) -> str:
    cleaned = redact_secrets(text or "")
    clipped = cleaned[:max_len] + ("..." if len(cleaned) > max_len else "")
    return clipped.encode("latin-1", errors="replace").decode("latin-1")


def build_pdf_report(report_data: dict[str, Any]) -> bytes:
    """Render a structured PDF security audit report using fpdf2."""
    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    project = report_data["project"]
    scan = report_data["scan"]
    covs = report_data["scanner_coverage"]
    findings = report_data["findings"]

    pdf.set_font("Helvetica", "B", 16)
    pdf.cell(0, 10, "CyberShield Security Audit Report", new_x="LMARGIN", new_y="NEXT")

    pdf.set_font("Helvetica", "", 10)
    pdf.cell(0, 6, _pdf_safe(f"Project: {project['name']} ({project['source_type']})"), new_x="LMARGIN", new_y="NEXT")
    target = project.get("target_url") or project.get("archive_filename") or "-"
    pdf.cell(0, 6, _pdf_safe(f"Target: {target}"), new_x="LMARGIN", new_y="NEXT")
    pdf.cell(0, 6, _pdf_safe(f"Scan ID: {scan['id']} | Status: {scan['status']}"), new_x="LMARGIN", new_y="NEXT")
    pdf.cell(0, 6, _pdf_safe(f"Generated: {report_data['generated_at']}"), new_x="LMARGIN", new_y="NEXT")
    pdf.ln(4)

    sev = scan["severity_distribution"]
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, "Severity Distribution", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 10)
    pdf.cell(
        0,
        6,
        f"Total: {scan['total_findings']} | Critical: {sev['critical']} | High: {sev['high']} | Medium: {sev['medium']} | Low: {sev['low']} | Info: {sev['informational']}",
        new_x="LMARGIN",
        new_y="NEXT",
    )
    pdf.ln(3)

    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, "Scanner Coverage", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 9)
    for c in covs:
        pdf.multi_cell(
            0,
            5,
            _pdf_safe(f"- {c['scanner_name']}: {c['status'].upper()} ({c['detail']})"),
            new_x="LMARGIN",
            new_y="NEXT",
        )
    pdf.ln(3)

    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, f"Findings ({len(findings)})", new_x="LMARGIN", new_y="NEXT")
    for idx, f in enumerate(findings[:100], start=1):
        pdf.set_font("Helvetica", "B", 10)
        loc = f"{f['file_path']}:{f['line_number']}" if f.get("line_number") else (f.get("file_path") or ".")
        pdf.multi_cell(
            0,
            5,
            _pdf_safe(f"{idx}. [{f['severity'].upper()}] {f['title']} ({f['scanner_source']})"),
            new_x="LMARGIN",
            new_y="NEXT",
        )
        pdf.set_font("Helvetica", "", 9)
        pdf.multi_cell(
            0,
            5,
            _pdf_safe(f"Rule: {f['rule_id']} | Location: {loc} | Confidence: {f['confidence']} | Status: {f['validation_status']}"),
            new_x="LMARGIN",
            new_y="NEXT",
        )
        if f.get("description"):
            pdf.multi_cell(0, 5, _pdf_safe(f"Description: {f['description']}"), new_x="LMARGIN", new_y="NEXT")
        if f.get("remediation_guidance"):
            pdf.multi_cell(0, 5, _pdf_safe(f"Remediation: {f['remediation_guidance']}"), new_x="LMARGIN", new_y="NEXT")
        pdf.ln(2)

    return bytes(pdf.output())
