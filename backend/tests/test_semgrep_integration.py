"""Phase 6 tests for real isolated Semgrep SAST execution on vulnerable and clean projects."""

from __future__ import annotations

import io
import time
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core.config import Settings, get_settings
from app.core.database import Base, get_db
from app.integrations.registry import get_orchestrator
from app.integrations.semgrep_adapter import SemgrepAdapter
from app.main import create_app
from app.workers.container_runner import is_docker_available
from app.workers.orchestrator import ScanOrchestrator


def _make_env(tmp_path: Path):
    db_file = tmp_path / "test_semgrep.db"
    storage_dir = tmp_path / "storage"
    storage_dir.mkdir(parents=True, exist_ok=True)
    engine = create_engine(
        f"sqlite:///{db_file.as_posix()}",
        connect_args={"check_same_thread": False},
        future=True,
    )
    TestingSession = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    Base.metadata.create_all(bind=engine)
    settings = Settings(database_url=f"sqlite:///{db_file.as_posix()}", storage_root=storage_dir)
    orch = ScanOrchestrator(
        session_factory=TestingSession,
        settings_provider=lambda: settings,
        adapters=[SemgrepAdapter()],
    )
    app = create_app()

    def override_get_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[get_orchestrator] = lambda: orch
    return TestClient(app)


def _zip_bytes(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for k, v in files.items():
            zf.writestr(k, v)
    return buf.getvalue()


def _wait_scan(client: TestClient, scan_id: str) -> dict:
    for _ in range(120):
        detail = client.get(f"/api/v1/scans/{scan_id}").json()
        if detail["scan"]["status"] in {"completed", "failed", "cancelled"}:
            return detail
        time.sleep(0.5)
    raise AssertionError("Scan did not complete in time")


def test_real_semgrep_detects_vulnerabilities_and_handles_clean_project(tmp_path: Path):
    if not is_docker_available():
        pytest.skip("Docker daemon not available")

    client = _make_env(tmp_path)

    vuln_zip = _zip_bytes(
        {
            "app.py": (
                "import subprocess\n"
                "def run(cmd):\n"
                "    return subprocess.run(cmd, shell=True)\n"
                "def query(cur, uid):\n"
                "    cur.execute(f'SELECT * FROM users WHERE id={uid}')\n"
            ),
            "web.js": "const el = document.getElementById('x'); el.innerHTML = userInput;\n",
        }
    )
    up_res = client.post(
        "/api/v1/projects/upload",
        files={"file": ("vuln.zip", vuln_zip, "application/zip")},
    )
    assert up_res.status_code == 201
    vuln_project_id = up_res.json()["project"]["id"]

    scan_res = client.post(
        "/api/v1/scans",
        json={"project_id": vuln_project_id, "scanners": ["semgrep"]},
    )
    assert scan_res.status_code == 202
    detail = _wait_scan(client, scan_res.json()["scan"]["id"])
    assert detail["scan"]["status"] == "completed"
    assert detail["scan"]["total_findings"] >= 3
    assert detail["coverages"][0]["status"] == "ran"

    findings = client.get(f"/api/v1/scans/{detail['scan']['id']}/findings").json()
    rule_ids = {f["rule_id"] for f in findings}
    assert "cybershield.python.security.subprocess-shell-true" in rule_ids
    assert "cybershield.python.security.sql-string-concat" in rule_ids
    assert "cybershield.js.security.dangerously-set-innerhtml" in rule_ids
    for f in findings:
        assert f["file_path"] in {"app.py", "web.js"}
        assert f["line_number"] is not None

    # Clean project should produce 0 findings and coverage "ran"
    clean_zip = _zip_bytes({"safe.py": "def add(a: int, b: int) -> int:\n    return a + b\n"})
    clean_up = client.post(
        "/api/v1/projects/upload",
        files={"file": ("clean.zip", clean_zip, "application/zip")},
    )
    clean_scan = client.post(
        "/api/v1/scans",
        json={"project_id": clean_up.json()["project"]["id"], "scanners": ["semgrep"]},
    )
    clean_detail = _wait_scan(client, clean_scan.json()["scan"]["id"])
    assert clean_detail["scan"]["status"] == "completed"
    assert clean_detail["scan"]["total_findings"] == 0
    assert clean_detail["coverages"][0]["status"] == "ran"
