"""Phase 13 tests for explicit approval, isolated validation + real Semgrep rescan, and rollback."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app.core.config import Settings, get_settings
from app.core.database import Base, get_db
from app.main import create_app
from app.models.entities import AuditLog, Finding, Project, Scan
from app.workers.container_runner import is_docker_available


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _setup_app(tmp_path: Path, *, docker_enabled: bool = True):
    db_file = tmp_path / "test_apply.db"
    ws = tmp_path / "workspace"
    ws.mkdir(parents=True, exist_ok=True)
    app_py = ws / "app.py"
    app_py.write_text(
        "import subprocess\n\ndef run_cmd(user_cmd):\n    return subprocess.run(user_cmd, shell=True)\n",
        encoding="utf-8",
    )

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
        docker_execution_enabled=docker_enabled,
    )

    with TestingSession() as db:
        proj = Project(
            name="apply-proj",
            source_type="zip",
            workspace_path=str(ws),
            detected_stack={"languages": ["Python"]},
        )
        db.add(proj)
        db.flush()
        scan = Scan(project_id=proj.id, status="completed", total_findings=1)
        db.add(scan)
        db.flush()
        finding = Finding(
            scan_id=scan.id,
            fingerprint="fp-apply-1",
            scanner_source="semgrep",
            rule_id="cybershield.python.security.subprocess-shell-true",
            title="Command injection via shell=True",
            description="Avoid shell=True in subprocess calls.",
            severity="high",
            confidence="high",
            category="sast",
            cwe="CWE-78",
            file_path="app.py",
            line_number=4,
            evidence="subprocess.run(user_cmd, shell=True)",
            remediation_guidance="Use shell=False and list arguments.",
            validation_status="confirmed",
        )
        db.add(finding)
        db.commit()
        ids = (finding.id, scan.id, proj.id)

    app = create_app()

    def override_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_settings] = lambda: settings
    return TestClient(app), ws, app_py, ids, TestingSession


def _propose(client: TestClient, finding_id: str, original_snippet: str, proposed_snippet: str) -> dict:
    fake = httpx.Response(
        200,
        json={
            "model": "openai/gpt-4o-mini",
            "choices": [
                {
                    "message": {
                        "content": json.dumps(
                            {
                                "target_file_path": "app.py",
                                "original_snippet": original_snippet,
                                "proposed_snippet": proposed_snippet,
                                "explanation": "Replace shell=True with argument list execution.",
                                "side_effects": "Callers must provide argv sequence.",
                                "confidence": "high",
                                "limitations": "Verify caller invocations.",
                            }
                        )
                    }
                }
            ],
        },
    )
    with patch("app.integrations.openrouter_client.OpenRouterClient._post_json", return_value=fake):
        res = client.post(f"/api/v1/findings/{finding_id}/propose-patch")
    assert res.status_code == 201, res.text
    return res.json()


def test_rejected_patch_never_modifies_workspace(tmp_path: Path):
    client, _, app_py, (finding_id, _, _), Session = _setup_app(tmp_path)
    before = _sha256_file(app_py)
    prop = _propose(
        client,
        finding_id,
        "def run_cmd(user_cmd):\n    return subprocess.run(user_cmd, shell=True)",
        "def run_cmd(args: list[str]):\n    return subprocess.run(args, shell=False, check=True)",
    )

    rej = client.post(
        f"/api/v1/patches/{prop['id']}/reject",
        json={"reviewer": "sec-reviewer", "comment": "Need custom wrapper"},
    )
    assert rej.status_code == 200
    body = rej.json()
    assert body["status"] == "rejected"
    assert body["approvals"][0]["decision"] == "rejected"
    assert body["approvals"][0]["rollback_performed"] is False
    assert _sha256_file(app_py) == before

    # Subsequent approval of rejected patch must fail cleanly
    dup = client.post(f"/api/v1/patches/{prop['id']}/approve")
    assert dup.status_code == 409

    with Session() as db:
        events = list(db.scalars(select(AuditLog.event_type)).all())
        assert "patch.rejected" in events


def test_automatic_rollback_when_syntax_or_rescan_fails(tmp_path: Path):
    client, _, app_py, (finding_id, _, _), Session = _setup_app(tmp_path)
    before = _sha256_file(app_py)

    # Proposal introducing Python syntax error must be caught before live write and rolled back
    bad_prop = _propose(
        client,
        finding_id,
        "def run_cmd(user_cmd):\n    return subprocess.run(user_cmd, shell=True)",
        "def run_cmd(args:\n    return subprocess.run(args, shell=False)",
    )
    res = client.post(f"/api/v1/patches/{bad_prop['id']}/approve")
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "rolled_back"
    assert data["approvals"][0]["validation_status"] == "failed"
    assert data["approvals"][0]["rollback_performed"] is True
    assert data["approvals"][0]["before_hash"] == before
    assert data["approvals"][0]["after_hash"] == before
    assert _sha256_file(app_py) == before

    # If Docker rescan still detects vulnerability (patch didn't actually remove shell=True), rollback!
    if is_docker_available():
        still_vuln_prop = _propose(
            client,
            finding_id,
            "def run_cmd(user_cmd):\n    return subprocess.run(user_cmd, shell=True)",
            "def run_cmd(user_cmd):\n    # still vulnerable comment\n    return subprocess.run(user_cmd, shell=True)",
        )
        res2 = client.post(f"/api/v1/patches/{still_vuln_prop['id']}/approve")
        assert res2.status_code == 200
        d2 = res2.json()
        assert d2["status"] == "rolled_back"
        assert d2["approvals"][0]["rollback_performed"] is True
        assert "still detected" in d2["approvals"][0]["validation_output"]
        assert _sha256_file(app_py) == before


def test_real_isolated_semgrep_rescan_verifies_fix_and_manual_rollback_restores(tmp_path: Path):
    assert is_docker_available(), "Docker Desktop must be running for isolated Semgrep verification test"
    client, _, app_py, (finding_id, _, _), Session = _setup_app(tmp_path, docker_enabled=True)
    before = _sha256_file(app_py)

    prop = _propose(
        client,
        finding_id,
        "def run_cmd(user_cmd):\n    return subprocess.run(user_cmd, shell=True)",
        "def run_cmd(args: list[str]):\n    return subprocess.run(args, shell=False, check=True)",
    )
    # Still unapplied prior to approval
    assert _sha256_file(app_py) == before

    app_res = client.post(
        f"/api/v1/patches/{prop['id']}/approve",
        json={"reviewer": "lead-sec", "comment": "Verified minimal fix"},
    )
    assert app_res.status_code == 200, app_res.text
    body = app_res.json()
    assert body["status"] == "verified"
    approval = body["approvals"][0]
    assert approval["decision"] == "approved"
    assert approval["validation_status"] == "passed"
    assert approval["rollback_performed"] is False
    assert approval["before_hash"] == before
    assert approval["after_hash"] and approval["after_hash"] != before
    assert "Isolated semgrep rescan completed" in approval["validation_output"]
    assert "shell=False" in app_py.read_text(encoding="utf-8")
    assert _sha256_file(app_py) == approval["after_hash"]

    # Manual rollback restores exact pre-patch bytes
    rb = client.post(
        f"/api/v1/patches/{prop['id']}/rollback",
        json={"reviewer": "lead-sec", "comment": "Regression check rollback"},
    )
    assert rb.status_code == 200
    rb_body = rb.json()
    assert rb_body["status"] == "rolled_back"
    assert len(rb_body["approvals"]) == 2
    assert rb_body["approvals"][-1]["decision"] == "rollback"
    assert rb_body["approvals"][-1]["after_hash"] == before
    assert _sha256_file(app_py) == before

    with Session() as db:
        f = db.get(Finding, finding_id)
        assert f is not None and f.validation_status == "confirmed"
        events = list(db.scalars(select(AuditLog.event_type)).all())
        assert "patch.verified" in events
        assert "patch.rolled_back" in events
