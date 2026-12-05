"""Phase 12 tests for AI remediation patch proposal generation, validation, and immutability."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from unittest.mock import patch

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from unidiff import PatchSet

from app.core.config import Settings, get_settings
from app.core.database import Base, get_db
from app.main import create_app
from app.models.entities import AuditLog, Finding, Project, Scan
from app.services.patch_generator import PatchGenerationError, validate_unified_diff_single_target


def _sha256_tree(root: Path) -> dict[str, str]:
    digests: dict[str, str] = {}
    for p in sorted(root.rglob("*")):
        if p.is_file():
            digests[p.relative_to(root).as_posix()] = hashlib.sha256(p.read_bytes()).hexdigest()
    return digests


def _setup_workspace_and_finding(
    tmp_path: Path,
    *,
    file_path: str = "src/app.py",
    category: str = "sast",
    source_type: str = "zip",
    create_file: bool = True,
):
    db_file = tmp_path / "test_patches.db"
    ws = tmp_path / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    if create_file:
        target = ws / "src" / "app.py"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(
            b"import subprocess\r\n\r\ndef run_cmd(user_cmd):\r\n    return subprocess.run(user_cmd, shell=True)\r\n"
        )
        (ws / "src" / "other.py").write_text("x = 1\n", encoding="utf-8")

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
        openrouter_api_key="dummy-patch-key",
        openrouter_model="openai/gpt-4o-mini",
    )

    with TestingSession() as db:
        proj = Project(
            name="patch-proj",
            source_type=source_type,
            workspace_path=str(ws) if source_type == "zip" else None,
            detected_stack={"languages": ["Python"]},
        )
        db.add(proj)
        db.flush()
        scan = Scan(project_id=proj.id, status="completed", total_findings=1)
        db.add(scan)
        db.flush()
        finding = Finding(
            scan_id=scan.id,
            fingerprint="fp-patch-1",
            scanner_source="semgrep",
            rule_id="cybershield.python.security.subprocess-shell-true",
            title="OS Command Injection",
            description="subprocess.run called with shell=True",
            severity="high",
            confidence="high",
            category=category,
            cwe="CWE-78",
            file_path=file_path,
            line_number=4,
            evidence="subprocess.run(user_cmd, shell=True)",
            remediation_guidance="Use shell=False and shlex.split or argument lists.",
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
    return TestClient(app), ws, ids, TestingSession


def test_propose_patch_creates_valid_diff_preserves_crlf_and_never_edits_workspace(tmp_path: Path):
    client, ws, (finding_id, scan_id, _), Session = _setup_workspace_and_finding(tmp_path)
    before_digests = _sha256_tree(ws)

    ai_payload = {
        "target_file_path": "src/app.py",
        "original_snippet": "def run_cmd(user_cmd):\n    return subprocess.run(user_cmd, shell=True)",
        "proposed_snippet": "def run_cmd(args: list[str]):\n    return subprocess.run(args, shell=False, check=True)",
        "explanation": "Replaces shell=True string invocation with argument-list execution.",
        "side_effects": "Callers passing raw shell command strings must pass argument lists instead.",
        "confidence": "high",
        "limitations": "Caller signatures were not inspected outside src/app.py.",
    }
    fake_resp = httpx.Response(
        200,
        json={"model": "openai/gpt-4o-mini", "choices": [{"message": {"content": json.dumps(ai_payload)}}]},
    )

    with patch("app.integrations.openrouter_client.OpenRouterClient._post_json", return_value=fake_resp):
        res = client.post(f"/api/v1/findings/{finding_id}/propose-patch")

    assert res.status_code == 201
    data = res.json()
    assert data["status"] == "pending"
    assert data["file_path"] == "src/app.py"
    assert "\r\n" in data["original_code"]
    assert "\r\n" in data["proposed_code"]
    assert data["confidence"] == "high"
    assert "side_effects" in data and data["side_effects"]

    patch_set = PatchSet(data["unified_diff"])
    assert len(patch_set) == 1
    assert patch_set[0].path == "src/app.py"

    # Workspace on disk MUST remain completely untouched
    assert _sha256_tree(ws) == before_digests

    # Endpoints for scan/patch retrieval + audit trail
    scan_patches = client.get(f"/api/v1/scans/{scan_id}/patches").json()
    assert len(scan_patches) == 1 and scan_patches[0]["id"] == data["id"]

    with Session() as db:
        events = list(db.scalars(select(AuditLog.event_type)).all())
        assert "patch.proposed" in events


def test_propose_patch_rejects_unrelated_file_or_snippet_mismatch_and_unsafe_paths(tmp_path: Path):
    client, ws, (finding_id, _, _), _ = _setup_workspace_and_finding(tmp_path)
    before = _sha256_tree(ws)

    unrelated_payload = {
        "target_file_path": "src/other.py",
        "original_snippet": "x = 1",
        "proposed_snippet": "x = 2",
        "explanation": "Unrelated edit",
    }
    fake_unrelated = httpx.Response(
        200, json={"choices": [{"message": {"content": json.dumps(unrelated_payload)}}]}
    )
    with patch("app.integrations.openrouter_client.OpenRouterClient._post_json", return_value=fake_unrelated):
        r1 = client.post(f"/api/v1/findings/{finding_id}/propose-patch")
    assert r1.status_code == 422

    mismatch_payload = {
        "target_file_path": "src/app.py",
        "original_snippet": "non_existent_code_line()",
        "proposed_snippet": "fixed_line()",
        "explanation": "Invalid snippet",
    }
    fake_mismatch = httpx.Response(
        200, json={"choices": [{"message": {"content": json.dumps(mismatch_payload)}}]}
    )
    with patch("app.integrations.openrouter_client.OpenRouterClient._post_json", return_value=fake_mismatch):
        r2 = client.post(f"/api/v1/findings/{finding_id}/propose-patch")
    assert r2.status_code == 422

    # Traversal finding path rejected without calling OpenRouter
    c_trav, _, (trav_id, _, _), _ = _setup_workspace_and_finding(
        tmp_path / "trav", file_path="../etc/passwd"
    )
    r3 = c_trav.post(f"/api/v1/findings/{trav_id}/propose-patch")
    assert r3.status_code == 422

    # Secret finding disallowed for AI patch synthesis
    c_sec, _, (sec_id, _, _), _ = _setup_workspace_and_finding(tmp_path / "sec", category="secret")
    r4 = c_sec.post(f"/api/v1/findings/{sec_id}/propose-patch")
    assert r4.status_code == 422

    assert _sha256_tree(ws) == before


def test_validate_unified_diff_rejects_multi_file_and_traversal():
    multi_diff = (
        "--- a/src/app.py\n+++ b/src/app.py\n@@ -1 +1 @@\n-a\n+b\n"
        "--- a/src/other.py\n+++ b/src/other.py\n@@ -1 +1 @@\n-c\n+d\n"
    )
    with pytest.raises(PatchGenerationError):
        validate_unified_diff_single_target(multi_diff, "src/app.py")

    trav_diff = "--- a/../evil.py\n+++ b/../evil.py\n@@ -1 +1 @@\n-a\n+b\n"
    with pytest.raises(PatchGenerationError):
        validate_unified_diff_single_target(trav_diff, "src/app.py")
