"""Isolated patch validation, approval/rejection, application, rescan verification, and rollback."""

from __future__ import annotations

import ast
import hashlib
import json
import shutil
import threading
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

from sqlalchemy.orm import Session
from unidiff import PatchSet

from app.core.config import Settings
from app.integrations.base import ScanExecutionContext, ScannerAdapter
from app.integrations.gitleaks_adapter import GitleaksAdapter
from app.integrations.semgrep_adapter import SemgrepAdapter
from app.integrations.trivy_adapter import TrivyAdapter
from app.models.entities import AuditLog, Finding, PatchApproval, PatchProposal, Project
from app.services.patch_generator import PatchGenerationError, validate_unified_diff_single_target


class PatchApplicationError(RuntimeError):
    """Structured error raised when patch approval, application, validation, or rollback fails."""

    def __init__(self, message: str, *, code: str = "patch_application_error", status_code: int = 409) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.status_code = status_code


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _resolve_safe_workspace_file(workspace_path: str | Path, rel_path: str) -> tuple[str, Path]:
    cleaned = (rel_path or "").strip().replace("\\", "/")
    if not cleaned or cleaned.startswith("/") or (len(cleaned) >= 2 and cleaned[1] == ":"):
        raise PatchApplicationError("Invalid patch target path.", code="unsafe_patch_path", status_code=422)
    posix = PurePosixPath(cleaned)
    if posix.is_absolute() or ".." in posix.parts:
        raise PatchApplicationError("Traversal components rejected in patch path.", code="unsafe_patch_path", status_code=422)

    ws_root = Path(workspace_path).resolve()
    candidate = ws_root / posix.as_posix()
    if candidate.is_symlink():
        raise PatchApplicationError("Symlink patch targets are disallowed.", code="unsafe_patch_path", status_code=422)
    resolved = candidate.resolve()
    try:
        resolved.relative_to(ws_root)
    except ValueError as exc:
        raise PatchApplicationError("Patch path escapes project workspace.", code="unsafe_patch_path", status_code=422) from exc
    return posix.as_posix(), resolved


def apply_unified_diff_to_text(original_text: str, unified_diff: str, expected_rel_path: str) -> str:
    """Apply a validated single-file unified diff in memory, verifying every context/removed line."""
    try:
        validate_unified_diff_single_target(unified_diff, expected_rel_path)
    except PatchGenerationError as exc:
        raise PatchApplicationError(exc.message, code=exc.code, status_code=exc.status_code) from exc

    eol = "\r\n" if "\r\n" in original_text else "\n"
    norm = original_text.replace("\r\n", "\n")
    had_trailing_nl = norm.endswith("\n")
    orig_lines = norm.splitlines()

    patch_set = PatchSet(unified_diff)
    patched_file = patch_set[0]

    result_lines: list[str] = []
    cursor = 0
    for hunk in sorted(patched_file, key=lambda h: h.source_start):
        start_idx = max(0, hunk.source_start - 1) if hunk.source_start > 0 else 0
        if start_idx < cursor or start_idx > len(orig_lines):
            raise PatchApplicationError(
                "Hunk line offset out of bounds for current target file.",
                code="patch_context_mismatch",
                status_code=409,
            )
        result_lines.extend(orig_lines[cursor:start_idx])
        src_idx = start_idx

        for line in hunk:
            raw_val = line.value.rstrip("\r\n")
            if line.is_context:
                if src_idx >= len(orig_lines) or orig_lines[src_idx] != raw_val:
                    raise PatchApplicationError(
                        "Patch context mismatch: target file has changed since proposal generation.",
                        code="patch_context_mismatch",
                        status_code=409,
                    )
                result_lines.append(orig_lines[src_idx])
                src_idx += 1
            elif line.is_removed:
                if src_idx >= len(orig_lines) or orig_lines[src_idx] != raw_val:
                    raise PatchApplicationError(
                        "Patch removal mismatch: expected original line not found in target file.",
                        code="patch_context_mismatch",
                        status_code=409,
                    )
                src_idx += 1
            elif line.is_added:
                result_lines.append(raw_val)

        cursor = src_idx

    result_lines.extend(orig_lines[cursor:])
    joined = eol.join(result_lines)
    if had_trailing_nl or (result_lines and norm.endswith("\n")):
        joined += eol
    return joined


def validate_syntax_safe(file_path: str, patched_text: str) -> tuple[bool, str]:
    """Run non-executing host syntax checks appropriate to file type."""
    ext = Path(file_path).suffix.lower()
    if ext == ".py":
        try:
            ast.parse(patched_text, filename=file_path)
            return True, "Static validation: Python AST parsed without syntax errors."
        except SyntaxError as exc:
            return False, f"Static validation failed: Python SyntaxError at line {exc.lineno}: {exc.msg}"

    if ext == ".json":
        try:
            json.loads(patched_text)
            return True, "Static validation: JSON parsed cleanly."
        except json.JSONDecodeError as exc:
            return False, f"Static validation failed: invalid JSON ({exc.msg} at line {exc.lineno})."

    if ext in (".xml", ".svg"):
        try:
            import defusedxml.ElementTree as SafeET

            SafeET.fromstring(patched_text)
            return True, "Static validation: XML parsed cleanly via defusedxml."
        except Exception as exc:
            return False, f"Static validation failed: invalid XML ({exc})."

    return True, f"Static extension check: no local AST engine for '{ext or 'text'}'; relying on isolated scanner rescan."


def _select_rescan_adapter(scanner_source: str, override: ScannerAdapter | None) -> ScannerAdapter:
    if override is not None:
        return override
    key = (scanner_source or "").strip().lower()
    if key == "trivy":
        return TrivyAdapter()
    if key == "gitleaks":
        return GitleaksAdapter()
    return SemgrepAdapter()


def run_isolated_rescan(
    *,
    staging_workspace: Path,
    scan_output_dir: Path,
    finding: Finding,
    project: Project,
    settings: Settings,
    adapter_override: ScannerAdapter | None = None,
) -> tuple[bool, str]:
    """Re-run the relevant scanner inside an isolated container against the staged patched workspace."""
    adapter = _select_rescan_adapter(finding.scanner_source, adapter_override)
    ctx = ScanExecutionContext(
        scan_id=f"rescan-{finding.id[:8]}",
        project_id=project.id,
        source_type="zip",
        workspace_dir=staging_workspace,
        target_url=None,
        output_dir=scan_output_dir,
        settings=settings,
        cancel_event=threading.Event(),
        detected_stack=project.detected_stack or {},
    )
    res = adapter.run(ctx)
    if res.status != "completed":
        return (
            False,
            f"Isolated {adapter.name} rescan did not complete ({res.status}): {res.error_message or 'no details'}",
        )

    target_rel = finding.file_path.strip().replace("\\", "/")
    non_meta = [f for f in res.findings if not f.is_meta]
    same_file = [f for f in non_meta if f.file_path.strip().replace("\\", "/") == target_rel]
    same_rule = [f for f in same_file if f.rule_id == finding.rule_id]

    if same_rule:
        # Check if finding at target line region still remains
        orig_line = finding.line_number
        if orig_line is None or any(abs((f.line_number or 0) - orig_line) <= 2 for f in same_rule):
            lines_str = ", ".join(str(f.line_number or "?") for f in same_rule)
            return (
                False,
                f"Isolated {adapter.name} rescan still detected '{finding.rule_id}' in {target_rel} (line(s): {lines_str}).",
            )

    return (
        True,
        f"Isolated {adapter.name} rescan completed (exit={res.exit_code}): target finding '{finding.rule_id}' is resolved in {target_rel} ({len(non_meta)} total finding(s) remain in workspace).",
    )


def _backup_paths(settings: Settings, project_id: str, proposal_id: str) -> tuple[Path, Path, Path]:
    backup_dir = (settings.storage_root / "projects" / project_id / "backups" / proposal_id).resolve()
    return backup_dir, backup_dir / "target.bak", backup_dir / "manifest.json"


def reject_patch_proposal(
    db: Session,
    proposal: PatchProposal,
    *,
    reviewer: str = "local-operator",
    comment: str = "",
) -> PatchProposal:
    """Explicitly reject a pending patch proposal without modifying workspace files."""
    if proposal.status != "pending":
        raise PatchApplicationError(
            f"Only pending proposals can be rejected (current status: {proposal.status}).",
            code="invalid_proposal_state",
            status_code=409,
        )

    approval = PatchApproval(
        proposal_id=proposal.id,
        decision="rejected",
        reviewer=reviewer or "local-operator",
        comment=comment or "",
        validation_status="skipped",
        validation_output="Rejected by operator; original workspace untouched.",
        rollback_performed=False,
    )
    proposal.status = "rejected"
    db.add(approval)
    db.add(
        AuditLog(
            event_type="patch.rejected",
            actor=reviewer or "local-operator",
            scan_id=proposal.scan_id,
            proposal_id=proposal.id,
            summary=f"Rejected patch proposal for {proposal.file_path}",
            details={"comment": comment},
        )
    )
    db.commit()
    db.refresh(proposal)
    return proposal


def approve_and_apply_patch(
    db: Session,
    proposal: PatchProposal,
    settings: Settings,
    *,
    reviewer: str = "local-operator",
    comment: str = "",
    adapter_override: ScannerAdapter | None = None,
) -> PatchProposal:
    """Explicitly approve a proposal, test inside an isolated staging copy, rescan, and keep or roll back."""
    if proposal.status != "pending":
        raise PatchApplicationError(
            f"Only pending proposals can be approved (current status: {proposal.status}).",
            code="invalid_proposal_state",
            status_code=409,
        )

    finding = db.get(Finding, proposal.finding_id)
    if finding is None:
        raise PatchApplicationError("Associated finding no longer exists.", code="finding_missing", status_code=404)

    scan = finding.scan
    project = db.get(Project, scan.project_id) if scan else None
    if project is None or not project.workspace_path:
        raise PatchApplicationError("Project workspace not available for patch application.", code="workspace_missing", status_code=422)

    rel_path, live_target = _resolve_safe_workspace_file(project.workspace_path, proposal.file_path)
    if rel_path != finding.file_path.strip().replace("\\", "/"):
        raise PatchApplicationError("Proposal file path does not match finding target path.", code="fingerprint_mismatch", status_code=409)
    if not live_target.is_file():
        raise PatchApplicationError(f"Target file '{rel_path}' missing in workspace.", code="target_not_found", status_code=404)

    original_bytes = live_target.read_bytes()
    before_hash = _sha256_bytes(original_bytes)
    try:
        original_text = original_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise PatchApplicationError("Target file is not valid UTF-8 text.", code="unsupported_encoding", status_code=422) from exc

    # Persist backup snapshot before staging or applying
    backup_dir, bak_file, manifest_file = _backup_paths(settings, project.id, proposal.id)
    backup_dir.mkdir(parents=True, exist_ok=True)
    bak_file.write_bytes(original_bytes)
    manifest_file.write_text(
        json.dumps(
            {
                "proposal_id": proposal.id,
                "finding_id": finding.id,
                "finding_fingerprint": finding.fingerprint,
                "file_path": rel_path,
                "before_hash": before_hash,
                "created_at": datetime.now(timezone.utc).isoformat(),
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    staging_root = (settings.storage_root / "projects" / project.id / "staging" / proposal.id).resolve()
    staging_ws = staging_root / "ws"
    staging_out = staging_root / "out"

    logs: list[str] = [f"Target verified: {rel_path} (finding={finding.fingerprint[:12]}, before_sha256={before_hash[:12]})."]
    validation_ok = False
    patched_bytes = b""

    try:
        patched_text = apply_unified_diff_to_text(original_text, proposal.unified_diff, rel_path)
        patched_bytes = patched_text.encode("utf-8")

        syntax_ok, syntax_msg = validate_syntax_safe(rel_path, patched_text)
        logs.append(syntax_msg)

        if syntax_ok:
            if staging_root.exists():
                shutil.rmtree(staging_root, ignore_errors=True)
            shutil.copytree(Path(project.workspace_path).resolve(), staging_ws, symlinks=False)
            staged_target = (staging_ws / rel_path).resolve()
            staged_target.write_bytes(patched_bytes)
            staging_out.mkdir(parents=True, exist_ok=True)

            rescan_ok, rescan_msg = run_isolated_rescan(
                staging_workspace=staging_ws,
                scan_output_dir=staging_out,
                finding=finding,
                project=project,
                settings=settings,
                adapter_override=adapter_override,
            )
            logs.append(rescan_msg)
            validation_ok = rescan_ok
    except PatchApplicationError as exc:
        logs.append(f"Patch application aborted: {exc.message}")
        validation_ok = False
    finally:
        shutil.rmtree(staging_root, ignore_errors=True)

    now = datetime.now(timezone.utc)
    if validation_ok:
        live_target.write_bytes(patched_bytes)
        after_hash = _sha256_bytes(patched_bytes)
        proposal.status = "verified"
        finding.validation_status = "remediated"
        approval = PatchApproval(
            proposal_id=proposal.id,
            decision="approved",
            reviewer=reviewer or "local-operator",
            comment=comment or "",
            before_hash=before_hash,
            after_hash=after_hash,
            validation_status="passed",
            validation_output="\n".join(logs),
            rollback_performed=False,
            applied_at=now,
        )
        db.add(approval)
        db.add(
            AuditLog(
                event_type="patch.verified",
                actor=reviewer or "local-operator",
                project_id=project.id,
                scan_id=proposal.scan_id,
                proposal_id=proposal.id,
                summary=f"Approved and verified patch for {rel_path}",
                details={"before_hash": before_hash, "after_hash": after_hash, "finding_id": finding.id},
            )
        )
    else:
        # Guarantee workspace matches pre-patch snapshot verbatim
        live_target.write_bytes(bak_file.read_bytes())
        after_hash = _sha256_bytes(live_target.read_bytes())
        proposal.status = "rolled_back"
        approval = PatchApproval(
            proposal_id=proposal.id,
            decision="approved",
            reviewer=reviewer or "local-operator",
            comment=comment or "",
            before_hash=before_hash,
            after_hash=after_hash,
            validation_status="failed",
            validation_output="\n".join(logs) + f"\nAutomatic rollback enforced; restored before_sha256={after_hash[:12]}.",
            rollback_performed=True,
            applied_at=None,
        )
        db.add(approval)
        db.add(
            AuditLog(
                event_type="patch.rolled_back",
                actor=reviewer or "local-operator",
                project_id=project.id,
                scan_id=proposal.scan_id,
                proposal_id=proposal.id,
                summary=f"Patch validation failed for {rel_path}; rolled back cleanly",
                details={"before_hash": before_hash, "after_hash": after_hash, "reason": logs[-1] if logs else ""},
            )
        )

    db.commit()
    db.refresh(proposal)
    return proposal


def rollback_patch_proposal(
    db: Session,
    proposal: PatchProposal,
    settings: Settings,
    *,
    reviewer: str = "local-operator",
    reason: str = "",
) -> PatchProposal:
    """Manually roll back a previously verified/applied patch using its stored immutable backup."""
    if proposal.status not in ("applied", "verified"):
        raise PatchApplicationError(
            f"Only applied or verified patches can be rolled back (current status: {proposal.status}).",
            code="invalid_proposal_state",
            status_code=409,
        )

    finding = db.get(Finding, proposal.finding_id)
    project = db.get(Project, finding.scan.project_id) if finding and finding.scan else None
    if project is None or not project.workspace_path:
        raise PatchApplicationError("Project workspace missing for rollback.", code="workspace_missing", status_code=422)

    rel_path, live_target = _resolve_safe_workspace_file(project.workspace_path, proposal.file_path)
    _, bak_file, manifest_file = _backup_paths(settings, project.id, proposal.id)
    if not bak_file.is_file() or not manifest_file.is_file():
        raise PatchApplicationError("Verified backup snapshot not found for this proposal.", code="backup_missing", status_code=404)

    manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    expected_before_hash = str(manifest.get("before_hash") or "")
    backup_bytes = bak_file.read_bytes()
    if _sha256_bytes(backup_bytes) != expected_before_hash:
        raise PatchApplicationError("Backup snapshot integrity check failed.", code="backup_corrupted", status_code=500)

    current_hash = _sha256_bytes(live_target.read_bytes()) if live_target.is_file() else None
    live_target.write_bytes(backup_bytes)
    restored_hash = _sha256_bytes(live_target.read_bytes())

    now = datetime.now(timezone.utc)
    proposal.status = "rolled_back"
    if finding:
        finding.validation_status = "confirmed"

    db.add(
        PatchApproval(
            proposal_id=proposal.id,
            decision="rollback",
            reviewer=reviewer or "local-operator",
            comment=reason or "Manual operator rollback",
            before_hash=current_hash,
            after_hash=restored_hash,
            validation_status="rolled_back",
            validation_output=f"Manual rollback executed; restored original {rel_path} (sha256={restored_hash[:12]}).",
            rollback_performed=True,
            applied_at=now,
        )
    )
    db.add(
        AuditLog(
            event_type="patch.rolled_back",
            actor=reviewer or "local-operator",
            project_id=project.id,
            scan_id=proposal.scan_id,
            proposal_id=proposal.id,
            summary=f"Manual rollback restored {rel_path}",
            details={"restored_hash": restored_hash, "reason": reason},
        )
    )
    db.commit()
    db.refresh(proposal)
    return proposal
