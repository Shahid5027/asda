"""Phase 11 tests for OpenRouter AI vulnerability explanation, secret redaction, and error resilience."""

from __future__ import annotations

import json
import os
from pathlib import Path
from unittest.mock import patch

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core.config import Settings, get_settings
from app.core.database import Base, get_db
from app.main import create_app
from app.models.entities import Finding, Project, Scan
from app.services.ai_explainer import build_sanitized_explanation_prompt


def _setup_finding(tmp_path: Path, *, category: str = "sast", api_key: str = "test-key"):
    db_file = tmp_path / "test_ai.db"
    ws = tmp_path / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    secret_val = "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
    (ws / "app.py").write_text(
        f'TOKEN = "{secret_val}"\nimport subprocess\nsubprocess.run(user_cmd, shell=True)\n',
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
        openrouter_api_key=api_key,
        openrouter_model="openai/gpt-4o-mini",
    )

    with TestingSession() as db:
        proj = Project(name="ai-proj", source_type="zip", workspace_path=str(ws), detected_stack={})
        db.add(proj)
        db.flush()
        scan = Scan(project_id=proj.id, status="completed", total_findings=1)
        db.add(scan)
        db.flush()
        finding = Finding(
            scan_id=scan.id,
            fingerprint="fp-ai-1",
            scanner_source="semgrep" if category != "secret" else "gitleaks",
            rule_id="cybershield.python.security.subprocess-shell-true",
            title="OS Command Injection",
            description=f"Uses shell=True near {secret_val}",
            severity="high",
            confidence="high",
            category=category,
            cwe="CWE-78",
            file_path="app.py",
            line_number=3,
            evidence=f"subprocess.run(user_cmd, shell=True) # {secret_val}",
            remediation_guidance="Use list args and shell=False.",
            validation_status="confirmed",
        )
        db.add(finding)
        db.commit()
        finding_id = finding.id

    app = create_app()

    def override_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_settings] = lambda: settings
    return TestClient(app), finding_id, secret_val, TestingSession


def test_prompt_excludes_raw_secrets_and_omits_code_context_for_secret_findings(tmp_path: Path):
    _, finding_id, secret_val, Session = _setup_finding(tmp_path, category="secret")
    with Session() as db:
        f = db.get(Finding, finding_id)
        p = db.get(Project, db.get(Scan, f.scan_id).project_id)
        prompt = build_sanitized_explanation_prompt(f, p)
        assert secret_val not in prompt
        assert "<untrusted_finding_data>" in prompt
        assert "Code context omitted for secret finding" in prompt


def test_missing_api_key_and_rate_limit_handled_gracefully(tmp_path: Path):
    client, finding_id, _, _ = _setup_finding(tmp_path, api_key="")
    res = client.post(f"/api/v1/findings/{finding_id}/explain")
    assert res.status_code == 503
    assert "OPENROUTER_API_KEY" in res.json()["message"]

    client2, finding_id2, _, _ = _setup_finding(tmp_path / "rate", api_key="dummy-key")
    fake_429 = httpx.Response(429, json={"error": "rate limit"})
    with patch("app.integrations.openrouter_client.OpenRouterClient._post_json", return_value=fake_429):
        res429 = client2.post(f"/api/v1/findings/{finding_id2}/explain")
        assert res429.status_code == 429

    fake_bad = httpx.Response(200, json={"choices": [{"message": {"content": "not json"}}]})
    with patch("app.integrations.openrouter_client.OpenRouterClient._post_json", return_value=fake_bad):
        res_bad = client2.post(f"/api/v1/findings/{finding_id2}/explain")
        assert res_bad.status_code == 502


def test_explain_persists_structured_ai_advisory(tmp_path: Path):
    client, finding_id, secret_val, _ = _setup_finding(tmp_path, api_key="dummy-key")
    payload = {
        "simple_explanation": "Running shell=True passes the command through a shell interpreter.",
        "potential_impact": "Attackers controlling input can execute arbitrary OS commands.",
        "why_detected": "Semgrep matched subprocess.run(..., shell=True).",
        "evidence_explanation": "Line 3 invokes subprocess.run with shell=True.",
        "remediation_steps": ["Pass argument list instead of string", "Remove shell=True"],
        "limitations_and_uncertainty": "Exploitability depends on whether user_cmd can be influenced externally.",
    }
    fake_ok = httpx.Response(
        200,
        json={"model": "openai/gpt-4o-mini", "choices": [{"message": {"content": json.dumps(payload)}}]},
    )

    def inspect_post(self, endpoint, headers, body):
        sent_body = json.dumps(body)
        assert secret_val not in sent_body
        return fake_ok

    with patch("app.integrations.openrouter_client.OpenRouterClient._post_json", new=inspect_post):
        res = client.post(f"/api/v1/findings/{finding_id}/explain")

    assert res.status_code == 200
    body = res.json()
    assert body["ai_explanation"]["source"] == "ai_generated_advisory"
    assert body["ai_explanation"]["simple_explanation"] == payload["simple_explanation"]
    assert len(body["ai_explanation"]["remediation_steps"]) == 2
