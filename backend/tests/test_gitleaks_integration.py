"""Phase 8 tests for real isolated Gitleaks secret scanning and full secret redaction."""

from __future__ import annotations

import io
import time
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app.core.config import Settings, get_settings
from app.core.database import Base, get_db
from app.integrations.gitleaks_adapter import GitleaksAdapter
from app.integrations.registry import get_orchestrator
from app.main import create_app
from app.models.entities import AuditLog, Finding
from app.security.secret_redactor import redact_secrets
from app.workers.container_runner import is_docker_available
from app.workers.orchestrator import ScanOrchestrator


def _zip_bytes(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for k, v in files.items():
            zf.writestr(k, v)
    return buf.getvalue()


def test_secret_redactor_masks_tokens_and_literals():
    sample_pat = "ghp_" + "A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8"
    sample_aws = "AKIA" + "IOSFODNN7EXAMPLE"
    raw = f'GITHUB_TOKEN = "{sample_pat}"\nAWS_ACCESS_KEY_ID = "{sample_aws}"\n'
    redacted = redact_secrets(raw)
    assert sample_pat not in redacted
    assert sample_aws not in redacted
    assert "[REDACTED]" in redacted


def test_real_gitleaks_detects_and_completely_redacts_secrets(tmp_path: Path):
    if not is_docker_available():
        pytest.skip("Docker daemon not available")

    db_file = tmp_path / "test_gitleaks.db"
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
        adapters=[GitleaksAdapter()],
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

    # Synthetic test tokens built dynamically so test file itself avoids static secret matches
    dummy_ghp = "ghp_" + "9x8y7z6w5v4u3t2s1r0q9p8o7n6m5l4k3j2i"
    dummy_stripe = "sk_live_" + "51H7x9y2Z3a4B5c6D7e8F9g0H1i2J3k4L"
    archive = _zip_bytes(
        {
            "config.py": f'GITHUB_TOKEN = "{dummy_ghp}"\nSTRIPE_KEY = "{dummy_stripe}"\n',
        }
    )

    up_res = client.post(
        "/api/v1/projects/upload",
        files={"file": ("secrets.zip", archive, "application/zip")},
    )
    assert up_res.status_code == 201

    scan_res = client.post(
        "/api/v1/scans",
        json={"project_id": up_res.json()["project"]["id"], "scanners": ["gitleaks"]},
    )
    assert scan_res.status_code == 202
    scan_id = scan_res.json()["scan"]["id"]

    detail = None
    for _ in range(90):
        cur = client.get(f"/api/v1/scans/{scan_id}").json()
        if cur["scan"]["status"] in {"completed", "failed", "cancelled"}:
            detail = cur
            break
        time.sleep(0.4)

    assert detail is not None
    assert detail["scan"]["status"] == "completed"
    assert detail["coverages"][0]["status"] == "ran"
    assert detail["scan"]["total_findings"] >= 2

    findings_resp = client.get(f"/api/v1/scans/{scan_id}/findings")
    assert findings_resp.status_code == 200
    raw_api_text = findings_resp.text
    assert dummy_ghp not in raw_api_text
    assert dummy_stripe not in raw_api_text
    assert "REDACTED" in raw_api_text

    # Verify raw output file, DB findings, and AuditLogs contain zero unredacted secrets
    raw_report = storage_dir / "scan_outputs" / scan_id / "gitleaks" / "gitleaks.json"
    assert raw_report.exists()
    raw_report_text = raw_report.read_text(encoding="utf-8")
    assert dummy_ghp not in raw_report_text
    assert dummy_stripe not in raw_report_text

    with TestingSession() as db:
        for row in db.scalars(select(Finding)).all():
            assert dummy_ghp not in row.evidence
            assert dummy_stripe not in row.evidence
            assert dummy_ghp not in row.description
        for log in db.scalars(select(AuditLog)).all():
            assert dummy_ghp not in str(log.details)
            assert dummy_stripe not in str(log.details)
