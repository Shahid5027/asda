"""Scan job orchestration, queue execution, persistence, and cancellation."""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings, get_settings
from app.core.database import SessionLocal
from app.models.entities import (
    AuditLog,
    Finding,
    Project,
    Scan,
    ScanCoverage,
    ScanJob,
)
from app.security.secret_redactor import redact_secrets
from app.services.audit_refinement import build_source_to_sink_trace
from app.services.finding_normalizer import (
    build_scan_coverage,
    deduplicate_findings,
    make_meta_finding,
)
from app.integrations.base import AdapterResult, ScanExecutionContext, ScannerAdapter

logger = logging.getLogger(__name__)


class ScanOrchestrator:
    """Coordinates background scanner execution, job progress, and DB persistence."""

    def __init__(
        self,
        *,
        session_factory: sessionmaker[Session] | None = None,
        settings_provider: Callable[[], Settings] | None = None,
        adapters: Sequence[ScannerAdapter] | None = None,
        max_workers: int = 2,
    ) -> None:
        self._session_factory = session_factory or SessionLocal
        self._settings_provider = settings_provider or get_settings
        self._adapters: list[ScannerAdapter] = list(adapters or [])
        self._executor = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="cybershield-scan")
        self._lock = threading.Lock()
        self._cancel_events: dict[str, threading.Event] = {}

    def register_adapters(self, adapters: Sequence[ScannerAdapter]) -> None:
        self._adapters = list(adapters)

    def available_adapter_names(self) -> list[str]:
        return [a.name for a in self._adapters]

    def enqueue_scan(
        self,
        *,
        project_id: str,
        scanner_names: list[str] | None = None,
        scan_mode: str = "standard",
        authorization_confirmed: bool = False,
        run_async: bool = True,
    ) -> Scan:
        """Create a Scan + ScanJob records and dispatch execution."""
        settings = self._settings_provider()
        with self._session_factory() as db:
            project = db.get(Project, project_id)
            if project is None:
                raise ValueError(f"Project {project_id} not found.")

            selected = [
                a
                for a in self._adapters
                if a.supports(project.source_type)
                and ((not scanner_names and not a.opt_in_only) or (scanner_names and a.name in scanner_names))
            ]
            if not selected:
                raise ValueError(
                    f"No matching scanner adapters for source_type={project.source_type!r}."
                )

            scan = Scan(
                project_id=project.id,
                status="queued",
                scan_mode=scan_mode,
                target_url=project.target_url,
            )
            db.add(scan)
            db.flush()

            for adapter in selected:
                db.add(
                    ScanJob(
                        scan_id=scan.id,
                        scanner_name=adapter.name,
                        status="queued",
                        progress_pct=0,
                    )
                )

            db.add(
                AuditLog(
                    event_type="scan.queued",
                    project_id=project.id,
                    scan_id=scan.id,
                    summary=f"Queued {len(selected)} scanner job(s) for {project.name}",
                    details={"scanners": [a.name for a in selected], "mode": scan_mode},
                )
            )
            db.commit()
            db.refresh(scan)
            scan_id = scan.id

        cancel_event = threading.Event()
        with self._lock:
            self._cancel_events[scan_id] = cancel_event

        selected_names = [a.name for a in selected]
        if run_async:
            self._executor.submit(
                self._execute_scan,
                scan_id,
                selected_names,
                authorization_confirmed,
                cancel_event,
                settings,
            )
        else:
            self._execute_scan(
                scan_id,
                selected_names,
                authorization_confirmed,
                cancel_event,
                settings,
            )

        with self._session_factory() as db:
            refreshed = db.get(Scan, scan_id)
            assert refreshed is not None
            return refreshed

    def cancel_scan(self, scan_id: str) -> bool:
        """Signal cancellation for an active scan."""
        with self._lock:
            ev = self._cancel_events.get(scan_id)
        if ev is not None:
            ev.set()
            return True
        return False

    def _execute_scan(
        self,
        scan_id: str,
        selected_names: list[str],
        authorization_confirmed: bool,
        cancel_event: threading.Event,
        settings: Settings,
    ) -> None:
        all_findings = []
        executed_names = tuple(selected_names)

        try:
            with self._session_factory() as db:
                scan = db.get(Scan, scan_id)
                if scan is None:
                    return
                project = db.get(Project, scan.project_id)
                if project is None:
                    return
                scan.status = "running"
                scan.started_at = datetime.now(timezone.utc)
                db.commit()

                workspace_dir = Path(project.workspace_path) if project.workspace_path else None
                source_type = project.source_type
                target_url = project.target_url
                domain_verified = project.domain_verified
                detected_stack = dict(project.detected_stack or {})
                project_id = project.id

            output_root = (settings.storage_root / "scan_outputs" / scan_id).resolve()
            output_root.mkdir(parents=True, exist_ok=True)

            adapters_by_name = {a.name: a for a in self._adapters}

            for name in selected_names:
                if cancel_event.is_set():
                    self._mark_job_cancelled(scan_id, name)
                    all_findings.append(
                        make_meta_finding(
                            scanner_source=name,
                            kind="command-error",
                            title=f"{name} job cancelled",
                            description="Scan cancellation was requested before this job finished.",
                            recommendation="Re-run the scan to obtain full coverage.",
                        )
                    )
                    continue

                adapter = adapters_by_name[name]
                self._mark_job_running(scan_id, name)

                ctx = ScanExecutionContext(
                    scan_id=scan_id,
                    project_id=project_id,
                    source_type=source_type,
                    workspace_dir=workspace_dir,
                    target_url=target_url,
                    output_dir=output_root / name,
                    settings=settings,
                    cancel_event=cancel_event,
                    domain_verified=domain_verified,
                    authorization_confirmed=authorization_confirmed,
                    detected_stack=detected_stack,
                )

                try:
                    result = adapter.run(ctx)
                except Exception as exc:
                    logger.exception("Scanner adapter %s crashed on scan %s", name, scan_id)
                    result = AdapterResult(
                        scanner_name=name,
                        status="failed",
                        findings=[
                            make_meta_finding(
                                scanner_source=name,
                                kind="scan-error",
                                title=f"{name} adapter crashed unexpectedly",
                                description=str(exc)[:500],
                                recommendation="Inspect scanner worker logs and retry.",
                            )
                        ],
                        error_message=str(exc)[:500],
                    )

                self._finish_job(scan_id, result)
                all_findings.extend(result.findings)

            deduped = deduplicate_findings(all_findings)
            coverages = build_scan_coverage(deduped, executed_names)

            with self._session_factory() as db:
                scan = db.get(Scan, scan_id)
                if scan is None:
                    return

                counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0}
                for nf in deduped:
                    if not nf.is_meta:
                        counts[nf.severity] = counts.get(nf.severity, 0) + 1
                    trace = (
                        None
                        if nf.is_meta
                        else build_source_to_sink_trace(
                            category=nf.category,
                            scanner_source=nf.scanner_source,
                            rule_id=nf.rule_id,
                            file_path=nf.file_path,
                            line_number=nf.line_number,
                            evidence=nf.evidence,
                            workspace_dir=workspace_dir,
                        )
                    )
                    db.add(
                        Finding(
                            scan_id=scan.id,
                            fingerprint=nf.fingerprint,
                            scanner_source=nf.scanner_source,
                            rule_id=nf.rule_id,
                            title=redact_secrets(nf.title),
                            description=redact_secrets(nf.description),
                            severity=nf.severity,
                            confidence=nf.confidence,
                            category=nf.category,
                            cwe=nf.cwe,
                            owasp=nf.owasp,
                            file_path=nf.file_path,
                            line_number=nf.line_number,
                            evidence=redact_secrets(nf.evidence),
                            remediation_guidance=redact_secrets(nf.remediation_guidance),
                            references=list(nf.references),
                            validation_status=nf.validation_status,
                            source_to_sink_trace=trace,
                            is_meta=nf.is_meta,
                            detected_at=nf.detected_at,
                        )
                    )

                for cov in coverages:
                    db.add(
                        ScanCoverage(
                            scan_id=scan.id,
                            scanner_name=cov.scanner_name,
                            status=cov.status,
                            detail=cov.detail,
                            meta_finding_ids=list(cov.meta_finding_ids),
                        )
                    )

                scan.total_findings = sum(counts.values())
                scan.critical_count = counts["critical"]
                scan.high_count = counts["high"]
                scan.medium_count = counts["medium"]
                scan.low_count = counts["low"]
                scan.info_count = counts["informational"]
                scan.status = "cancelled" if cancel_event.is_set() else "completed"
                scan.completed_at = datetime.now(timezone.utc)

                db.add(
                    AuditLog(
                        event_type="scan.completed",
                        project_id=scan.project_id,
                        scan_id=scan.id,
                        summary=f"Scan {scan.status} with {scan.total_findings} deduplicated findings",
                        details={"counts": counts, "scanners": list(executed_names)},
                    )
                )
                db.commit()
        except Exception as exc:
            logger.exception("Fatal orchestrator failure on scan %s", scan_id)
            with self._session_factory() as db:
                scan = db.get(Scan, scan_id)
                if scan is not None:
                    scan.status = "failed"
                    scan.error_message = str(exc)[:500]
                    scan.completed_at = datetime.now(timezone.utc)
                    db.commit()
        finally:
            with self._lock:
                self._cancel_events.pop(scan_id, None)

    def _mark_job_running(self, scan_id: str, scanner_name: str) -> None:
        with self._session_factory() as db:
            job = db.scalar(
                select(ScanJob).where(ScanJob.scan_id == scan_id, ScanJob.scanner_name == scanner_name)
            )
            if job is not None:
                job.status = "running"
                job.progress_pct = 25
                job.started_at = datetime.now(timezone.utc)
                db.commit()

    def _mark_job_cancelled(self, scan_id: str, scanner_name: str) -> None:
        with self._session_factory() as db:
            job = db.scalar(
                select(ScanJob).where(ScanJob.scan_id == scan_id, ScanJob.scanner_name == scanner_name)
            )
            if job is not None:
                job.status = "cancelled"
                job.progress_pct = 100
                job.finished_at = datetime.now(timezone.utc)
                db.commit()

    def _finish_job(self, scan_id: str, result: AdapterResult) -> None:
        with self._session_factory() as db:
            job = db.scalar(
                select(ScanJob).where(
                    ScanJob.scan_id == scan_id, ScanJob.scanner_name == result.scanner_name
                )
            )
            if job is not None:
                job.status = result.status
                job.progress_pct = 100
                job.exit_code = result.exit_code
                job.container_id = result.container_id
                job.error_message = result.error_message
                job.finished_at = datetime.now(timezone.utc)
                db.commit()
