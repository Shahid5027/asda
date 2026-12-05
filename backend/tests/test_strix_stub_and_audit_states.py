"""Phase 15 tests for Cloudflare audit refinement (trace, validation states, FP suppression) and Strix safety gate."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app.core.config import Settings, get_settings
from app.core.database import Base, get_db, init_db
from app.integrations.strix_adapter import evaluate_strix_readiness
from app.main import create_app
from app.models.entities import AuditLog, Finding, Project, Scan
from app.workers.orchestrator import ScanOrchestrator
from app.integrations.registry import build_default_adapters


def _setup_phase15(tmp_path: Path):
    db_file = tmp_path / "phase15.db"
    ws = tmp_path / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    (ws / "routes.py").write_text(
        "import subprocess\n\ndef handle_run(user_input: str):\n    cmd = f'echo {user_input}'\n    return subprocess.run(cmd, shell=True)\n",
        encoding="utf-8",
    )

    engine = create_engine(
        f"sqlite:///{db_file.as_posix()}",
        connect_args={"check_same_thread": False},
        future=True,
    )
    TestingSession = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    init_db(engine)
    settings = Settings(
        database_url=f"sqlite:///{db_file.as_posix()}",
        storage_root=tmp_path / "storage",
        docker_execution_enabled=False,
        strix_enabled=False,
    )

    with TestingSession() as db:
        proj = Project(
            name="audit-proj",
            source_type="zip",
            workspace_path=str(ws),
            detected_stack={"languages": ["Python"]},
        )
        db.add(proj)
        db.flush()
        scan = Scan(project_id=proj.id, status="completed", total_findings=1, high_count=1)
        db.add(scan)
        db.flush()
        finding = Finding(
            scan_id=scan.id,
            fingerprint="fp-p15-1",
            scanner_source="semgrep",
            rule_id="cybershield.python.security.subprocess-shell-true",
            title="Command injection via shell=True",
            description="User input concatenated into shell=True",
            severity="high",
            confidence="medium",
            category="sast",
            cwe="CWE-78",
            file_path="routes.py",
            line_number=5,
            evidence="subprocess.run(cmd, shell=True)",
            remediation_guidance="Use argv list with shell=False.",
            validation_status="needs_validation",
        )
        db.add(finding)
        url_proj = Project(
            name="url-target",
            source_type="url",
            target_url="https://example.com",
            domain_verified=False,
        )
        db.add(url_proj)
        db.commit()
        ids = (finding.id, scan.id, url_proj.id)

    app = create_app()

    def override_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_settings] = lambda: settings
    return TestClient(app), ids, TestingSession, settings


def test_source_to_sink_trace_and_audit_state_suppression_workflow(tmp_path: Path):
    client, (finding_id, scan_id, _), Session, _ = _setup_phase15(tmp_path)

    # Generate deterministic Entrypoint -> Propagation -> Sink trace
    trace_res = client.post(f"/api/v1/findings/{finding_id}/trace")
    assert trace_res.status_code == 200
    trace = trace_res.json()["source_to_sink_trace"]
    assert trace is not None
    assert "Entrypoint: handle_run (routes.py:3)" in trace
    assert "Propagation:" in trace and "cmd" in trace
    assert "Sink: return subprocess.run(cmd, shell=True)" in trace

    # Confirm finding -> raises visibility and keeps count
    confirm_res = client.patch(
        f"/api/v1/findings/{finding_id}/audit-state",
        json={"validation_status": "confirmed", "confidence": "high", "reviewer": "auditor-1"},
    )
    assert confirm_res.status_code == 200
    assert confirm_res.json()["validation_status"] == "confirmed"
    assert confirm_res.json()["confidence"] == "high"
    assert confirm_res.json()["is_suppressed"] is False

    # Reject as false positive -> auto-suppresses and updates Scan active counts
    reject_res = client.patch(
        f"/api/v1/findings/{finding_id}/audit-state",
        json={
            "validation_status": "rejected",
            "suppression_reason": "Internal smoke fixture only",
            "reviewer": "auditor-1",
        },
    )
    assert reject_res.status_code == 200
    assert reject_res.json()["validation_status"] == "rejected"
    assert reject_res.json()["is_suppressed"] is True
    assert reject_res.json()["suppression_reason"] == "Internal smoke fixture only"

    active_list = client.get(f"/api/v1/scans/{scan_id}/findings").json()
    assert active_list == []
    with_suppressed = client.get(f"/api/v1/scans/{scan_id}/findings?include_suppressed=true").json()
    assert len(with_suppressed) == 1

    scan_detail = client.get(f"/api/v1/scans/{scan_id}").json()
    assert scan_detail["scan"]["total_findings"] == 0
    assert scan_detail["scan"]["high_count"] == 0

    with Session() as db:
        events = list(db.scalars(select(AuditLog.event_type)).all())
        assert "finding.audit_state_updated" in events


def test_strix_remains_disabled_by_safety_policy_and_exposes_gate_status(tmp_path: Path):
    client, (_, _, url_proj_id), Session, settings = _setup_phase15(tmp_path)

    status_res = client.get("/api/v1/system/strix-status")
    assert status_res.status_code == 200
    sdata = status_res.json()
    assert sdata["enabled"] is False
    assert sdata["safe_to_enable"] is False
    controls = {g["control"]: g for g in sdata["gates"]}
    assert controls["feature_flag_enabled"]["satisfied"] is False
    assert controls["restricted_network_egress_proxy"]["satisfied"] is False

    # Even if STRIX_ENABLED=true AND authorization/domain verified, missing egress firewall proxy MUST block execution
    forced_settings = Settings(
        database_url=settings.database_url,
        storage_root=settings.storage_root,
        strix_enabled=True,
        docker_execution_enabled=True,
    )
    readiness = evaluate_strix_readiness(
        forced_settings,
        authorization_confirmed=True,
        domain_verified=True,
        target_url="http://127.0.0.1:8080",  # strict non-lab target scope must also reject loopback!
    )
    assert readiness.enabled is False
    assert readiness.safe_to_enable is False

    # Orchestrator ignores Strix on normal default scan and cleanly marks not_run if explicitly opted in
    orch = ScanOrchestrator(
        session_factory=Session,
        settings_provider=lambda: forced_settings,
        adapters=build_default_adapters(),
        max_workers=1,
    )
    scan = orch.enqueue_scan(
        project_id=url_proj_id,
        scanner_names=["strix"],
        authorization_confirmed=True,
        run_async=False,
    )
    detail = client.get(f"/api/v1/scans/{scan.id}").json()
    assert detail["coverages"][0]["scanner_name"] == "strix"
    assert detail["coverages"][0]["status"] == "not_run"
    assert "disabled by safety policy" in detail["coverages"][0]["detail"]
