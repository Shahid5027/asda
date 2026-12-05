"""Phase 10 tests for findings filtering, sorting, and JSON/PDF report export."""

from __future__ import annotations

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core.database import Base, get_db
from app.main import create_app
from app.models.entities import Finding, Project, Scan, ScanCoverage


def test_findings_filter_sort_and_json_pdf_export(tmp_path):
    db_file = tmp_path / "test_report.db"
    engine = create_engine(
        f"sqlite:///{db_file.as_posix()}",
        connect_args={"check_same_thread": False},
        future=True,
    )
    TestingSession = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    Base.metadata.create_all(bind=engine)

    with TestingSession() as db:
        proj = Project(
            name="demo-store",
            source_type="zip",
            archive_filename="demo.zip",
            detected_stack={"languages": ["Python"], "frameworks": ["FastAPI"]},
        )
        db.add(proj)
        db.flush()
        scan = Scan(
            project_id=proj.id,
            status="completed",
            total_findings=2,
            high_count=1,
            low_count=1,
        )
        db.add(scan)
        db.flush()
        db.add(ScanCoverage(scan_id=scan.id, scanner_name="semgrep", status="ran", detail="Completed"))
        db.add_all(
            [
                Finding(
                    scan_id=scan.id,
                    fingerprint="fp-a",
                    scanner_source="semgrep",
                    rule_id="cybershield.python.sql",
                    title="SQL Injection Risk",
                    description="Dynamic SQL string interpolation",
                    severity="high",
                    confidence="high",
                    category="sast",
                    cwe="CWE-89",
                    file_path="b_api.py",
                    line_number=42,
                    evidence="cur.execute(f'SELECT * FROM t WHERE id={x}')",
                    remediation_guidance="Use bound parameters.",
                    validation_status="confirmed",
                ),
                Finding(
                    scan_id=scan.id,
                    fingerprint="fp-b",
                    scanner_source="trivy",
                    rule_id="CVE-2024-9999",
                    title="Outdated urllib3",
                    description="Upgrade dependency",
                    severity="low",
                    confidence="high",
                    category="dependency",
                    file_path="a_requirements.txt",
                    evidence="urllib3==1.25.0",
                    remediation_guidance="Upgrade to 2.2.2.",
                    validation_status="confirmed",
                ),
            ]
        )
        db.commit()
        scan_id = scan.id

    app = create_app()

    def override_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_db
    client = TestClient(app)

    # Filter by severity
    high_only = client.get(f"/api/v1/scans/{scan_id}/findings?severity=high").json()
    assert len(high_only) == 1
    assert high_only[0]["rule_id"] == "cybershield.python.sql"

    # Sort by file_path asc -> a_requirements.txt first
    by_file = client.get(f"/api/v1/scans/{scan_id}/findings?sort_by=file_path&sort_dir=asc").json()
    assert by_file[0]["file_path"] == "a_requirements.txt"

    # Search
    searched = client.get(f"/api/v1/scans/{scan_id}/findings?search=urllib3").json()
    assert len(searched) == 1

    # JSON export
    json_res = client.get(f"/api/v1/scans/{scan_id}/report.json")
    assert json_res.status_code == 200
    body = json_res.json()
    assert body["project"]["name"] == "demo-store"
    assert body["scan"]["severity_distribution"]["high"] == 1
    assert len(body["findings"]) == 2
    assert body["scanner_coverage"][0]["status"] == "ran"

    # PDF export
    pdf_res = client.get(f"/api/v1/scans/{scan_id}/report.pdf")
    assert pdf_res.status_code == 200
    assert pdf_res.headers["content-type"] == "application/pdf"
    assert pdf_res.content.startswith(b"%PDF-")
