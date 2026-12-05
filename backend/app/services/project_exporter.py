"""Secured project ZIP export and remediation summary builder."""

from __future__ import annotations

import io
import json
import os
import zipfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

from app.models.entities import Finding, PatchProposal, Project, Scan
from app.security.secret_redactor import redact_secrets

_EXCLUDED_DIR_PARTS = {
    ".git",
    ".hg",
    ".svn",
    ".cybershield",
    ".semgrep",
    ".trivy",
    ".gitleaks",
    "cybershield_tmp",
    "scanner_output",
    "__pycache__",
    ".venv",
}

_EXCLUDED_EXTENSIONS = {
    ".db",
    ".sqlite",
    ".sqlite3",
    ".sqlite-wal",
    ".sqlite-shm",
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".jks",
    ".keystore",
}

_EXCLUDED_EXACT_FILENAMES = {
    ".env",
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    ".npmrc",
    ".pypirc",
    ".netrc",
    "credentials.json",
    "secrets.json",
}

_ALLOWED_ENV_EXAMPLES = {".env.example", ".env.sample", ".env.template"}


class ProjectExportError(RuntimeError):
    """Raised when a project workspace cannot be safely exported as a ZIP archive."""

    def __init__(self, message: str, *, code: str = "export_error", status_code: int = 422) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.status_code = status_code


def should_exclude_export_path(rel_posix: str) -> str | None:
    """Return an exclusion reason if rel_posix must be omitted from secured export archives."""
    cleaned = rel_posix.strip().replace("\\", "/")
    if not cleaned or cleaned.startswith("/") or (len(cleaned) >= 2 and cleaned[1] == ":"):
        return "unsafe_path"

    posix = PurePosixPath(cleaned)
    if posix.is_absolute() or ".." in posix.parts:
        return "path_traversal"

    lower_parts = [part.lower() for part in posix.parts]
    for dir_part in lower_parts[:-1]:
        if dir_part in _EXCLUDED_DIR_PARTS:
            return f"internal_dir:{dir_part}"

    filename = lower_parts[-1]
    if filename in _ALLOWED_ENV_EXAMPLES:
        return None
    if filename in _EXCLUDED_EXACT_FILENAMES:
        return f"sensitive_file:{filename}"
    if filename.startswith(".env."):
        return "environment_secret_file"
    if filename.startswith("service-account") and filename.endswith(".json"):
        return "service_account_credentials"

    suffix = Path(filename).suffix.lower()
    if suffix in _EXCLUDED_EXTENSIONS:
        return f"excluded_extension:{suffix}"
    return None


def build_remediation_summary(
    *,
    project: Project,
    scans: list[Scan],
    proposals: list[PatchProposal],
    findings: list[Finding],
    exported_files: list[str] | None = None,
    excluded_files: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Build sanitized JSON-serializable scan + patch remediation summary."""
    latest_scan = sorted(scans, key=lambda s: s.created_at, reverse=True)[0] if scans else None

    verified_patches: list[dict[str, Any]] = []
    other_patches: list[dict[str, Any]] = []
    for p in proposals:
        latest_app = p.approvals[-1] if p.approvals else None
        entry = {
            "proposal_id": p.id,
            "file_path": p.file_path,
            "status": p.status,
            "confidence": p.confidence,
            "explanation": redact_secrets(p.explanation),
            "side_effects": redact_secrets(p.side_effects),
            "before_hash": latest_app.before_hash if latest_app else None,
            "after_hash": latest_app.after_hash if latest_app else None,
            "validation_status": latest_app.validation_status if latest_app else "not_run",
            "rollback_performed": latest_app.rollback_performed if latest_app else False,
        }
        if p.status in ("verified", "applied"):
            verified_patches.append(entry)
        else:
            other_patches.append(entry)

    non_meta_findings = [f for f in findings if not f.is_meta and not f.is_suppressed]
    remediated_count = sum(1 for f in non_meta_findings if f.validation_status == "remediated")
    unresolved_count = len(non_meta_findings) - remediated_count

    return {
        "schema_version": "1.0",
        "generated_by": "CyberShield",
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "project": {
            "id": project.id,
            "name": project.name,
            "source_type": project.source_type,
            "detected_stack": project.detected_stack or {},
        },
        "scan_summary": (
            {
                "latest_scan_id": latest_scan.id,
                "status": latest_scan.status,
                "total_findings": latest_scan.total_findings,
                "critical_count": latest_scan.critical_count,
                "high_count": latest_scan.high_count,
                "medium_count": latest_scan.medium_count,
                "low_count": latest_scan.low_count,
                "info_count": latest_scan.info_count,
                "remediated_findings_count": remediated_count,
                "remaining_findings_count": unresolved_count,
            }
            if latest_scan
            else None
        ),
        "patch_summary": {
            "applied_and_verified_count": len(verified_patches),
            "non_applied_count": len(other_patches),
            "applied_and_verified": verified_patches,
            "rejected_pending_or_rolled_back": other_patches,
        },
        "export_manifest": {
            "exported_file_count": len(exported_files or []),
            "excluded_file_count": len(excluded_files or []),
            "excluded_files": excluded_files or [],
        },
    }


def format_remediation_markdown(summary: dict[str, Any]) -> str:
    """Format sanitized remediation summary as human-readable Markdown."""
    proj = summary["project"]
    scan = summary.get("scan_summary")
    ps = summary["patch_summary"]
    manifest = summary["export_manifest"]

    lines = [
        f"# CyberShield Secured Export Remediation Summary — {proj['name']}",
        "",
        f"- **Project ID:** `{proj['id']}`",
        f"- **Exported At:** `{summary['exported_at']}`",
        f"- **Exported Project Files:** `{manifest['exported_file_count']}`",
        f"- **Excluded Sensitive/Internal Files:** `{manifest['excluded_file_count']}`",
        "",
        "## Scan Summary",
    ]
    if scan:
        lines.extend(
            [
                f"- **Latest Scan:** `{scan['latest_scan_id']}` (`{scan['status']}`)",
                f"- **Findings Recorded:** `{scan['total_findings']}` "
                f"(Critical: {scan['critical_count']}, High: {scan['high_count']}, "
                f"Medium: {scan['medium_count']}, Low: {scan['low_count']}, Info: {scan['info_count']})",
                f"- **Remediated via Verified Patches:** `{scan['remediated_findings_count']}`",
                f"- **Remaining Findings:** `{scan['remaining_findings_count']}`",
            ]
        )
    else:
        lines.append("- No scans executed.")

    lines.extend(["", "## Applied and Verified Patches"])
    if ps["applied_and_verified"]:
        for item in ps["applied_and_verified"]:
            before = (item.get("before_hash") or "n/a")[:12]
            after = (item.get("after_hash") or "n/a")[:12]
            lines.append(
                f"- `{item['file_path']}` (`{item['proposal_id'][:8]}`) — status=`{item['status']}`, "
                f"validation=`{item['validation_status']}`, hash `{before}` -> `{after}`: {item['explanation']}"
            )
    else:
        lines.append("- None applied.")

    if ps["rejected_pending_or_rolled_back"]:
        lines.extend(["", "## Non-Applied Proposals (Pending / Rejected / Rolled Back)"])
        for item in ps["rejected_pending_or_rolled_back"]:
            lines.append(
                f"- `{item['file_path']}` (`{item['proposal_id'][:8]}`) — status=`{item['status']}`, "
                f"rollback={item['rollback_performed']}"
            )

    if manifest["excluded_files"]:
        lines.extend(["", "## Excluded Internal or Sensitive Paths"])
        for ex in manifest["excluded_files"]:
            lines.append(f"- `{ex['path']}` ({ex['reason']})")

    return "\n".join(lines) + "\n"


def export_secured_project_zip(
    *,
    project: Project,
    scans: list[Scan],
    proposals: list[PatchProposal],
    findings: list[Finding],
) -> tuple[bytes, dict[str, Any]]:
    """Package sanitized project workspace files plus verified remediation summary into a clean ZIP."""
    if project.source_type != "zip" or not project.workspace_path:
        raise ProjectExportError(
            "Only projects with a local source workspace can be exported as a secured ZIP archive.",
            code="unsupported_export_target",
            status_code=422,
        )

    ws_root = Path(project.workspace_path).resolve()
    if not ws_root.is_dir():
        raise ProjectExportError(
            "Project workspace directory no longer exists on disk.",
            code="workspace_missing",
            status_code=404,
        )

    exported_files: list[str] = []
    excluded_files: list[dict[str, str]] = []

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for dirpath, dirnames, filenames in os.walk(ws_root, topdown=True, followlinks=False):
            current_dir = Path(dirpath)
            rel_dir = current_dir.relative_to(ws_root)

            # Prune symlinks and excluded directories early
            kept_dirs: list[str] = []
            for dname in sorted(dirnames):
                cand_dir = current_dir / dname
                rel_cand = (rel_dir / dname).as_posix()
                if cand_dir.is_symlink():
                    excluded_files.append({"path": rel_cand, "reason": "symlink_skipped"})
                    continue
                if dname.lower() in _EXCLUDED_DIR_PARTS:
                    excluded_files.append({"path": rel_cand, "reason": f"internal_dir:{dname.lower()}"})
                    continue
                kept_dirs.append(dname)
            dirnames[:] = kept_dirs

            for fname in sorted(filenames):
                cand_file = current_dir / fname
                rel_posix = (rel_dir / fname).as_posix()
                if cand_file.is_symlink():
                    excluded_files.append({"path": rel_posix, "reason": "symlink_skipped"})
                    continue
                try:
                    resolved = cand_file.resolve()
                    resolved.relative_to(ws_root)
                except (OSError, ValueError):
                    excluded_files.append({"path": rel_posix, "reason": "unsafe_path_skipped"})
                    continue

                reason = should_exclude_export_path(rel_posix)
                if reason is not None:
                    excluded_files.append({"path": rel_posix, "reason": reason})
                    continue

                # Avoid colliding with CyberShield's generated summary artifact names
                if rel_posix in ("CYBERSHIELD_REMEDIATION_SUMMARY.json", "CYBERSHIELD_REMEDIATION_SUMMARY.md"):
                    excluded_files.append({"path": rel_posix, "reason": "reserved_summary_filename"})
                    continue

                zf.write(resolved, arcname=rel_posix)
                exported_files.append(rel_posix)

        summary = build_remediation_summary(
            project=project,
            scans=scans,
            proposals=proposals,
            findings=findings,
            exported_files=exported_files,
            excluded_files=excluded_files,
        )
        zf.writestr("CYBERSHIELD_REMEDIATION_SUMMARY.json", json.dumps(summary, indent=2, ensure_ascii=False))
        zf.writestr("CYBERSHIELD_REMEDIATION_SUMMARY.md", format_remediation_markdown(summary))

    return buf.getvalue(), summary
