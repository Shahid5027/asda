"""Phase 1 foundation tests covering health, database models, CORS, and error handling."""

from __future__ import annotations

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect
from sqlalchemy.orm import sessionmaker

from app.core.database import Base, get_db
from app.main import create_app
from app.models.entities import (
    AuditLog,
    Finding,
    PatchApproval,
    PatchProposal,
    Project,
    Scan,
    ScanCoverage,
    ScanJob,
)


def _make_test_client(tmp_path):
    db_file = tmp_path / "test_foundation.db"
    engine = create_engine(
        f"sqlite:///{db_file.as_posix()}",
        connect_args={"check_same_thread": False},
        future=True,
    )
    TestingSession = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    Base.metadata.create_all(bind=engine)

    app = create_app()

    def override_get_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    return TestClient(app), engine, TestingSession


def test_health_and_system_status(tmp_path):
    client, _, _ = _make_test_client(tmp_path)
    res = client.get("/api/v1/health")
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "ok"
    assert body["database"] == "connected"
    assert body["version"] == "0.1.0"

    status_res = client.get("/api/v1/system/status")
    assert status_res.status_code == 200
    status_body = status_res.json()
    assert "ai_configured" in status_body
    assert "openrouter_api_key" not in status_body


def test_all_core_tables_and_relationships(tmp_path):
    _, engine, TestingSession = _make_test_client(tmp_path)
    inspector = inspect(engine)
    tables = set(inspector.get_table_names())
    expected = {
        "projects",
        "scans",
        "findings",
        "scan_jobs",
        "scan_coverages",
        "patch_proposals",
        "patch_approvals",
        "audit_logs",
    }
    assert expected.issubset(tables)

    with TestingSession() as db:
        proj = Project(name="demo", source_type="zip", archive_filename="demo.zip", detected_stack={"languages": ["Python"]})
        db.add(proj)
        db.flush()

        scan = Scan(project_id=proj.id, status="queued")
        db.add(scan)
        db.flush()

        job = ScanJob(scan_id=scan.id, scanner_name="semgrep", status="queued")
        cov = ScanCoverage(scan_id=scan.id, scanner_name="semgrep", status="not_run", detail="queued")
        finding = Finding(
            scan_id=scan.id,
            fingerprint="fp-1",
            scanner_source="semgrep",
            rule_id="python.lang.security.audit.test",
            title="Test finding",
            severity="medium",
            confidence="medium",
        )
        db.add_all([job, cov, finding])
        db.flush()

        prop = PatchProposal(
            scan_id=scan.id,
            finding_id=finding.id,
            file_path="app.py",
            original_code="x = 1",
            proposed_code="x = 2",
            unified_diff="--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-x = 1\n+x = 2\n",
            explanation="Example",
        )
        db.add(prop)
        db.flush()

        appr = PatchApproval(proposal_id=prop.id, decision="approved", validation_status="pending")
        log = AuditLog(event_type="scan.created", project_id=proj.id, scan_id=scan.id, summary="Created")
        db.add_all([appr, log])
        db.commit()

        assert len(proj.scans) == 1
        assert len(scan.findings) == 1
        assert len(prop.approvals) == 1


def test_list_endpoints_and_cors(tmp_path):
    client, _, _ = _make_test_client(tmp_path)
    proj_res = client.get("/api/v1/projects", headers={"Origin": "http://localhost:3000"})
    assert proj_res.status_code == 200
    assert proj_res.json() == []
    assert proj_res.headers.get("access-control-allow-origin") == "http://localhost:3000"

    scan_res = client.get("/api/v1/scans")
    assert scan_res.status_code == 200
    assert scan_res.json() == []

    missing = client.get("/api/v1/does-not-exist")
    assert missing.status_code == 404
    assert missing.json()["error"] == "http_error"
