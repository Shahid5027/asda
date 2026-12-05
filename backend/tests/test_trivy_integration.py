"""Phase 7 tests for real isolated Trivy SCA & IaC/misconfiguration scanning."""

from __future__ import annotations

import io
import time
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core.config import PROJECT_ROOT, Settings, get_settings
from app.core.database import Base, get_db
from app.integrations.registry import get_orchestrator
from app.integrations.trivy_adapter import TrivyAdapter
from app.main import create_app
from app.workers.container_runner import is_docker_available
from app.workers.orchestrator import ScanOrchestrator


def _zip_bytes(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for k, v in files.items():
            zf.writestr(k, v)
    return buf.getvalue()


def test_real_trivy_detects_vulnerable_dependencies_and_misconfigs(tmp_path: Path):
    if not is_docker_available():
        pytest.skip("Docker daemon not available")

    real_trivy_cache = PROJECT_ROOT / "storage" / "trivy-cache"
    if not (real_trivy_cache / "db" / "trivy.db").exists():
        pytest.skip("Controlled Trivy DB cache not warmed yet")

    db_file = tmp_path / "test_trivy.db"
    storage_dir = tmp_path / "storage"
    storage_dir.mkdir(parents=True, exist_ok=True)

    engine = create_engine(
        f"sqlite:///{db_file.as_posix()}",
        connect_args={"check_same_thread": False},
        future=True,
    )
    TestingSession = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    Base.metadata.create_all(bind=engine)
    settings = Settings(
        database_url=f"sqlite:///{db_file.as_posix()}",
        storage_root=storage_dir,
        trivy_cache_dir=real_trivy_cache,
    )

    orch = ScanOrchestrator(
        session_factory=TestingSession,
        settings_provider=lambda: settings,
        adapters=[TrivyAdapter()],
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
    client = TestClient(app)

    archive = _zip_bytes(
        {
            "requirements.txt": "requests==2.25.0\npyyaml==5.3.1\n",
            "Dockerfile": "FROM python:3.12-slim\nCMD [\"python\", \"app.py\"]\n",
        }
    )
    up_res = client.post(
        "/api/v1/projects/upload",
        files={"file": ("trivy-sample.zip", archive, "application/zip")},
    )
    assert up_res.status_code == 201
    proj_id = up_res.json()["project"]["id"]

    scan_res = client.post(
        "/api/v1/scans",
        json={"project_id": proj_id, "scanners": ["trivy"]},
    )
    assert scan_res.status_code == 202
    scan_id = scan_res.json()["scan"]["id"]

    detail = None
    for _ in range(120):
        cur = client.get(f"/api/v1/scans/{scan_id}").json()
        if cur["scan"]["status"] in {"completed", "failed", "cancelled"}:
            detail = cur
            break
        time.sleep(0.5)

    assert detail is not None
    assert detail["scan"]["status"] == "completed"
    assert detail["coverages"][0]["status"] == "ran"

    findings = client.get(f"/api/v1/scans/{scan_id}/findings").json()
    dep_findings = [f for f in findings if f["category"] == "dependency"]
    misconfig_findings = [f for f in findings if f["category"] == "misconfiguration"]

    assert len(dep_findings) >= 2
    assert any(f["rule_id"].startswith("CVE-") for f in dep_findings)
    assert any("fixed in" in f["evidence"] or "Upgrade" in f["remediation_guidance"] for f in dep_findings)
    assert len(misconfig_findings) >= 1
    assert any(f["file_path"] == "Dockerfile" for f in misconfig_findings)
