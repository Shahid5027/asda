"""Phase 14 tests for secured project ZIP export, sensitive-file exclusion, and remediation summaries."""

from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app.core.config import Settings, get_settings
from app.core.database import Base, get_db
from app.integrations.base import AdapterResult
from app.main import create_app
from app.models.entities import AuditLog, Finding, Project, Scan


def _setup_export_fixture(tmp_path: Path):
    db_file = tmp_path / "cybershield.db"
    ws = tmp_path / "workspace"
    (ws / "src").mkdir(parents=True, exist_ok=True)
    (ws / "src" / "app.py").write_text(
        "import subprocess\n\ndef run(cmd):\n    return subprocess.run(cmd, shell=True)\n",
        encoding="utf-8",
    )
    (ws / ".env.example").write_text("OPENROUTER_API_KEY=replace_me\n", encoding="utf-8")

    # Sensitive / internal files that MUST be excluded from secured export ZIP
    (ws / ".env").write_text("OPENROUTER_API_KEY=sk-or-v1-secret1234567890abcdef12345\n", encoding="utf-8")
    (ws / ".env.production").write_text("SECRET_KEY=supersecret\n", encoding="utf-8")
    (ws / "local.sqlite3").write_bytes(b"SQLite format 3\x00dummy")
    (ws / "private.key").write_text("-----BEGIN PRIVATE KEY-----\nabc\n", encoding="utf-8")
    (ws / "credentials.json").write_text('{"token": "raw"}\n', encoding="utf-8")
    (ws / ".git").mkdir()
    (ws / ".git" / "config").write_text("[core]\n", encoding="utf-8")
    (ws / "scanner_output").mkdir()
    (ws / "scanner_output" / "semgrep.json").write_text("{}", encoding="utf-8")

    engine = create_engine(
        f"sqlite:///{db_file.as_posix()}",
        connect_args={"check_same_thread": False},
        future=True,
    )
    TestingSession = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    Base.metadata.create_all(bind=engine)
    settings = Settings(
        database_url=f"sqlite:///{db_file.as_posix()}",
        storage_root=tmp_path / "storage",
        openrouter_api_key="dummy-key",
        openrouter_model="openai/gpt-4o-mini",
        docker_execution_enabled=False,
    )

    with TestingSession() as db:
        proj = Project(
            name="export-demo",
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
            fingerprint="fp-exp-1",
            scanner_source="semgrep",
            rule_id="cybershield.python.security.subprocess-shell-true",
            title="Command injection via shell=True",
            description="Avoid shell=True",
            severity="high",
            confidence="high",
            category="sast",
            file_path="src/app.py",
            line_number=4,
            evidence="subprocess.run(cmd, shell=True)",
            remediation_guidance="Use shell=False",
            validation_status="confirmed",
        )
        db.add(finding)
        url_proj = Project(name="url-only", source_type="url", target_url="https://example.com")
        db.add(url_proj)
        db.commit()
        ids = (proj.id, scan.id, finding.id, url_proj.id)

    app = create_app()

    def override_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_settings] = lambda: settings
    return TestClient(app), ws, ids, TestingSession


def test_secured_zip_export_contains_verified_fixes_excludes_secrets_and_extracts_cleanly(tmp_path: Path):
    client, ws, (project_id, _, finding_id, url_proj_id), Session = _setup_export_fixture(tmp_path)

    # Propose & approve patch using mocked clean rescan result
    fake_ai = httpx.Response(
        200,
        json={
            "model": "openai/gpt-4o-mini",
            "choices": [
                {
                    "message": {
                        "content": json.dumps(
                            {
                                "target_file_path": "src/app.py",
                                "original_snippet": "def run(cmd):\n    return subprocess.run(cmd, shell=True)",
                                "proposed_snippet": "def run(args: list[str]):\n    return subprocess.run(args, shell=False, check=True)",
                                "explanation": "Removed shell=True to prevent command injection.",
                                "side_effects": "Expects list args.",
                                "confidence": "high",
                                "limitations": "Verify callers.",
                            }
                        )
                    }
                }
            ],
        },
    )
    with patch("app.integrations.openrouter_client.OpenRouterClient._post_json", return_value=fake_ai):
        prop_res = client.post(f"/api/v1/findings/{finding_id}/propose-patch")
    assert prop_res.status_code == 201
    proposal_id = prop_res.json()["id"]

    clean_rescan = AdapterResult(scanner_name="semgrep", status="completed", findings=[], exit_code=0)
    with patch("app.integrations.semgrep_adapter.SemgrepAdapter.run", return_value=clean_rescan):
        app_res = client.post(f"/api/v1/patches/{proposal_id}/approve")
    assert app_res.status_code == 200
    assert app_res.json()["status"] == "verified"

    # Export secured ZIP
    exp = client.get(f"/api/v1/projects/{project_id}/export.zip")
    assert exp.status_code == 200
    assert exp.headers["content-type"].startswith("application/zip")

    extract_dest = tmp_path / "extracted_export"
    with zipfile.ZipFile(io.BytesIO(exp.content), "r") as zf:
        names = set(zf.namelist())
        assert "src/app.py" in names
        assert ".env.example" in names
        assert "CYBERSHIELD_REMEDIATION_SUMMARY.json" in names
        assert "CYBERSHIELD_REMEDIATION_SUMMARY.md" in names

        # Sensitive files MUST be excluded
        for forbidden in (
            ".env",
            ".env.production",
            "local.sqlite3",
            "private.key",
            "credentials.json",
            ".git/config",
            "scanner_output/semgrep.json",
        ):
            assert forbidden not in names

        zf.extractall(extract_dest)

    patched_code = (extract_dest / "src" / "app.py").read_text(encoding="utf-8")
    assert "shell=False" in patched_code
    assert "shell=True" not in patched_code

    summary = json.loads((extract_dest / "CYBERSHIELD_REMEDIATION_SUMMARY.json").read_text(encoding="utf-8"))
    assert summary["patch_summary"]["applied_and_verified_count"] == 1
    assert summary["patch_summary"]["applied_and_verified"][0]["proposal_id"] == proposal_id
    assert summary["export_manifest"]["excluded_file_count"] >= 7
    assert "sk-or-v1-secret" not in (extract_dest / "CYBERSHIELD_REMEDIATION_SUMMARY.md").read_text(encoding="utf-8")

    # Summary JSON endpoint works directly
    sum_res = client.get(f"/api/v1/projects/{project_id}/remediation-summary")
    assert sum_res.status_code == 200
    assert sum_res.json()["patch_summary"]["applied_and_verified_count"] == 1

    # URL-only project cannot export source ZIP
    url_exp = client.get(f"/api/v1/projects/{url_proj_id}/export.zip")
    assert url_exp.status_code == 422

    with Session() as db:
        events = list(db.scalars(select(AuditLog.event_type)).all())
        assert "project.exported_zip" in events
