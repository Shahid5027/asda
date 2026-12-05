"""Phase 5 tests for Docker isolation policy, job lifecycle, timeouts, cancellation, and failure safety."""

from __future__ import annotations

import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app.core.config import Settings, get_settings
from app.core.database import Base, get_db
from app.integrations.base import AdapterResult, ScanExecutionContext, ScannerAdapter
from app.integrations.registry import get_orchestrator
from app.main import create_app
from app.models.entities import Project, ScanCoverage, ScanJob
from app.services.finding_normalizer import NormalizedFinding, compute_fingerprint
from app.workers.container_runner import (
    ContainerSecurityPolicyError,
    ContainerSpec,
    build_hardened_docker_command,
    is_docker_available,
    run_isolated_container,
    run_monitored_command,
)
from app.workers.orchestrator import ScanOrchestrator


def test_hardened_docker_command_policy_and_forbidden_flags(tmp_path: Path):
    ws = tmp_path / "ws"
    out = tmp_path / "out"
    ws.mkdir()

    spec = ContainerSpec(
        image="alpine:3.21",
        command=("echo", "ok"),
        workspace_dir=ws,
        output_dir=out,
        allow_network=False,
        memory_limit="512m",
        cpu_limit=0.5,
        pids_limit=64,
        timeout_seconds=30,
    )
    cmd = build_hardened_docker_command(spec, "test-worker")
    assert "--cap-drop=ALL" in cmd
    assert "--security-opt=no-new-privileges:true" in cmd
    assert "--network=none" in cmd
    assert "--read-only" in cmd
    assert "--privileged" not in cmd
    assert any(part.endswith(":/workspace:ro") for part in cmd)
    assert any(part.endswith(":/output:rw") for part in cmd)

    # Root user rejected
    with pytest.raises(ContainerSecurityPolicyError):
        build_hardened_docker_command(
            ContainerSpec(image="alpine:3.21", command=("id",), user="0:0"),
            "bad-root",
        )

    # Privileged flag rejected
    with pytest.raises(ContainerSecurityPolicyError):
        build_hardened_docker_command(
            ContainerSpec(image="alpine:3.21", command=("--privileged",)),
            "bad-priv",
        )

    # Docker socket mount rejected
    with pytest.raises(ContainerSecurityPolicyError):
        build_hardened_docker_command(
            ContainerSpec(
                image="alpine:3.21",
                command=("id",),
                workspace_dir=Path("/var/run/docker.sock"),
            ),
            "bad-sock",
        )


def test_monitored_command_enforces_timeout_and_cancellation():
    import sys

    timeout_res = run_monitored_command(
        [sys.executable, "-c", "import time; time.sleep(5)"],
        timeout_seconds=1,
    )
    assert timeout_res.timed_out is True
    assert timeout_res.cancelled is False

    ev = threading.Event()
    timer = threading.Timer(0.3, ev.set)
    timer.start()
    try:
        cancel_res = run_monitored_command(
            [sys.executable, "-c", "import time; time.sleep(5)"],
            timeout_seconds=10,
            cancel_event=ev,
        )
    finally:
        timer.cancel()
    assert cancel_res.cancelled is True


class _SuccessTestAdapter(ScannerAdapter):
    name = "semgrep"
    supported_sources = ("zip",)

    def run(self, ctx: ScanExecutionContext) -> AdapterResult:
        fp = compute_fingerprint(
            scanner_source="semgrep",
            rule_id="test.rule",
            file_path="app.py",
            line_number=1,
        )
        return AdapterResult(
            scanner_name=self.name,
            status="completed",
            exit_code=0,
            findings=[
                NormalizedFinding(
                    id="test-finding-1",
                    scanner_source="semgrep",
                    rule_id="test.rule",
                    title="Test Adapter Detection",
                    description="Produced by test adapter",
                    severity="medium",
                    confidence="high",
                    category="sast",
                    file_path="app.py",
                    line_number=1,
                    evidence="x = 1",
                    remediation_guidance="Fix x",
                    fingerprint=fp,
                )
            ],
        )


class _CrashingTestAdapter(ScannerAdapter):
    name = "trivy"
    supported_sources = ("zip",)

    def run(self, ctx: ScanExecutionContext) -> AdapterResult:
        raise RuntimeError("Simulated scanner worker crash")


def test_orchestrator_job_lifecycle_and_crash_isolation(tmp_path: Path):
    db_file = tmp_path / "test_orch.db"
    storage_dir = tmp_path / "storage"
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "app.py").write_text("print(1)\n", encoding="utf-8")

    engine = create_engine(
        f"sqlite:///{db_file.as_posix()}",
        connect_args={"check_same_thread": False},
        future=True,
    )
    TestingSession = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    Base.metadata.create_all(bind=engine)
    settings = Settings(database_url=f"sqlite:///{db_file.as_posix()}", storage_root=storage_dir)

    with TestingSession() as db:
        proj = Project(name="orch-test", source_type="zip", workspace_path=str(ws), detected_stack={})
        db.add(proj)
        db.commit()
        project_id = proj.id

    orch = ScanOrchestrator(
        session_factory=TestingSession,
        settings_provider=lambda: settings,
        adapters=[_SuccessTestAdapter(), _CrashingTestAdapter()],
    )

    app = create_app()
    app.dependency_overrides[get_db] = lambda: (yield from _yield_session(TestingSession))
    app.dependency_overrides[get_orchestrator] = lambda: orch

    client = TestClient(app)
    create_res = client.post("/api/v1/scans", json={"project_id": project_id})
    assert create_res.status_code == 202
    scan_id = create_res.json()["scan"]["id"]

    final_body = None
    for _ in range(40):
        detail = client.get(f"/api/v1/scans/{scan_id}").json()
        if detail["scan"]["status"] in {"completed", "failed", "cancelled"}:
            final_body = detail
            break
        time.sleep(0.05)

    assert final_body is not None
    assert final_body["scan"]["status"] == "completed"
    assert final_body["scan"]["total_findings"] == 1
    assert final_body["scan"]["medium_count"] == 1

    jobs = {j["scanner_name"]: j for j in final_body["jobs"]}
    assert jobs["semgrep"]["status"] == "completed"
    assert jobs["trivy"]["status"] == "failed"
    assert "Simulated scanner worker crash" in (jobs["trivy"]["error_message"] or "")

    covs = {c["scanner_name"]: c for c in final_body["coverages"]}
    assert covs["semgrep"]["status"] == "ran"
    assert covs["trivy"]["status"] == "error"


def _yield_session(factory):
    db = factory()
    try:
        yield db
    finally:
        db.close()


def test_real_docker_worker_execution_if_daemon_running(tmp_path: Path):
    if not is_docker_available():
        pytest.skip("Docker daemon not reachable during this unit run.")
    ws = tmp_path / "ws"
    out = tmp_path / "out"
    ws.mkdir()
    (ws / "hello.txt").write_text("hello-docker", encoding="utf-8")

    # Requires an existing local image or alpine; skip gracefully if offline/image absent
    res = run_isolated_container(
        ContainerSpec(
            image="alpine:3.21",
            command=("sh", "-c", "cat /workspace/hello.txt > /output/result.txt && id -u"),
            workspace_dir=ws,
            output_dir=out,
            allow_network=False,
            timeout_seconds=30,
        )
    )
    if res.exit_code == 125 and "Unable to find image" in res.stderr:
        pytest.skip("alpine:3.21 image not pulled locally yet.")
    assert res.exit_code == 0
    assert res.stdout.strip() == "1000"
    assert (out / "result.txt").read_text(encoding="utf-8") == "hello-docker"
