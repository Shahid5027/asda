"""Phase 9 tests for SSRF protection, DNS rebinding defense, domain verification, passive checks, and ZAP baseline."""

from __future__ import annotations

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

import pytest
import requests
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core.config import Settings, get_settings
from app.core.database import Base, get_db
from app.integrations.registry import get_orchestrator
from app.integrations.web_passive_adapter import WebPassiveAdapter
from app.integrations.zap_adapter import ZapAdapter
from app.main import create_app
from app.security.ssrf_guard import UnsafeTargetError, safe_get, validate_and_resolve_target
from app.workers.container_runner import is_docker_available
from app.workers.orchestrator import ScanOrchestrator


def _make_client(tmp_path: Path, *, controlled_lab_mode: bool = False, adapters=None):
    db_file = tmp_path / "test_live_url.db"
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
        controlled_lab_mode=controlled_lab_mode,
    )
    orch = ScanOrchestrator(
        session_factory=TestingSession,
        settings_provider=lambda: settings,
        adapters=adapters if adapters is not None else [WebPassiveAdapter(), ZapAdapter()],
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


def test_ssrf_guard_blocks_unsafe_targets_and_redirect_ssrf():
    unsafe_urls = [
        "file:///etc/passwd",
        "ftp://example.com/resource",
        "http://localhost/admin",
        "http://127.0.0.1:8080/status",
        "http://10.0.0.1/",
        "http://172.16.5.4/",
        "http://192.168.1.1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/",
        "http://internal.corp/",
        "https://example.com:8443/nonstandard-port",
    ]
    for url in unsafe_urls:
        with pytest.raises(UnsafeTargetError):
            validate_and_resolve_target(url, allow_lab_targets=False)

    # Even in controlled lab mode, cloud metadata & forbidden schemes stay blocked
    with pytest.raises(UnsafeTargetError):
        validate_and_resolve_target("http://169.254.169.254/latest/meta-data/", allow_lab_targets=True)
    with pytest.raises(UnsafeTargetError):
        validate_and_resolve_target("file:///etc/passwd", allow_lab_targets=True)

    # DNS rebinding defense: mixed public + private DNS answer must be rejected
    with patch("app.security.ssrf_guard.resolve_target_ips", return_value=["93.184.216.34", "127.0.0.1"]):
        with pytest.raises(UnsafeTargetError):
            validate_and_resolve_target("https://rebind.example.com/")

    # Redirect SSRF defense: 302 redirect to localhost must raise UnsafeTargetError
    fake_redirect = requests.Response()
    fake_redirect.status_code = 302
    fake_redirect.headers["Location"] = "http://127.0.0.1/secret"
    fake_redirect._content = b""

    with patch("app.security.ssrf_guard.resolve_target_ips", return_value=["93.184.216.34"]):
        with patch.object(requests.Session, "get", return_value=fake_redirect):
            with pytest.raises(UnsafeTargetError):
                safe_get(requests.Session(), "https://public.example.com/")


def test_url_registration_rejects_unsafe_and_unauthorised(tmp_path: Path):
    client = _make_client(tmp_path, controlled_lab_mode=False)

    no_auth = client.post(
        "/api/v1/projects/url",
        json={"url": "https://example.com", "authorization_confirmed": False},
    )
    assert no_auth.status_code == 400
    assert no_auth.json()["error"] == "authorization_required"

    ssrf_res = client.post(
        "/api/v1/projects/url",
        json={"url": "http://169.254.169.254/latest/meta-data/", "authorization_confirmed": True},
    )
    assert ssrf_res.status_code == 400
    assert ssrf_res.json()["error"] == "unsafe_target"


def _start_lab_http_server(verify_token_holder: dict[str, str]):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/.well-known/cybershield-verify.txt":
                body = verify_token_holder["token"].encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if self.path == "/.env":
                body = b"DB_PASSWORD=supersecret123\nAPI_KEY=demo\n"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(body)
                return

            html = (
                f"<html><head>"
                f'<meta name="cybershield-verify" content="{verify_token_holder["token"]}">'
                f"</head><body><h1>Lab App</h1></body></html>"
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Server", "Apache/2.4.49")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Set-Cookie", "session=abc123; Path=/")
            self.end_headers()
            self.wfile.write(html)

        def log_message(self, format, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, server.server_address[1]


def test_controlled_lab_passive_and_domain_verification_and_zap(tmp_path: Path):
    token_holder = {"token": ""}
    server, port = _start_lab_http_server(token_holder)
    try:
        client = _make_client(tmp_path, controlled_lab_mode=True, adapters=[WebPassiveAdapter()])
        reg = client.post(
            "/api/v1/projects/url",
            json={
                "url": f"http://127.0.0.1:{port}/",
                "name": "Local Lab Target",
                "authorization_confirmed": True,
            },
        )
        assert reg.status_code == 201
        proj_id = reg.json()["project"]["id"]
        token_holder["token"] = reg.json()["verification_token"]

        verify_res = client.post(
            f"/api/v1/projects/{proj_id}/verify-domain",
            json={"method": "meta"},
        )
        assert verify_res.status_code == 200
        assert verify_res.json()["verified"] is True

        scan_res = client.post(
            "/api/v1/scans",
            json={"project_id": proj_id, "scanners": ["web_passive"], "authorization_confirmed": True},
        )
        assert scan_res.status_code == 202
        scan_id = scan_res.json()["scan"]["id"]

        detail = None
        for _ in range(40):
            cur = client.get(f"/api/v1/scans/{scan_id}").json()
            if cur["scan"]["status"] in {"completed", "failed", "cancelled"}:
                detail = cur
                break
            time.sleep(0.1)

        assert detail is not None
        assert detail["scan"]["status"] == "completed"
        assert detail["coverages"][0]["status"] == "ran"
        findings = client.get(f"/api/v1/scans/{scan_id}/findings").json()
        rule_ids = {f["rule_id"] for f in findings}
        assert "web.tls.no-https" in rule_ids
        assert "web.headers.missing-content-security-policy" in rule_ids
        assert "web.cors.wildcard-origin" in rule_ids
        assert "web.cookies.insecure-session" in rule_ids
        assert "web.exposure.env" in rule_ids
        assert "web.config.version-disclosure-server" in rule_ids

        # Test ZAP baseline against controlled server bound on 0.0.0.0 if ZAP image is pulled
        if is_docker_available():
            import subprocess

            chk = subprocess.run(
                ["docker", "image", "inspect", "ghcr.io/zaproxy/zaproxy:stable"],
                capture_output=True,
                shell=False,
                check=False,
            )
            if chk.returncode == 0:
                zap_client = _make_client(tmp_path / "zap", controlled_lab_mode=True, adapters=[ZapAdapter()])
                # Re-bind lab server on all interfaces so host.docker.internal is reachable from container
                server.shutdown()
                server.server_close()

                class AllIfServer(ThreadingHTTPServer):
                    allow_reuse_address = True

                all_server = AllIfServer(("0.0.0.0", port), server.RequestHandlerClass)
                threading.Thread(target=all_server.serve_forever, daemon=True).start()
                try:
                    zreg = zap_client.post(
                        "/api/v1/projects/url",
                        json={
                            "url": f"http://host.docker.internal:{port}/",
                            "authorization_confirmed": True,
                        },
                    )
                    assert zreg.status_code == 201
                    zscan = zap_client.post(
                        "/api/v1/scans",
                        json={
                            "project_id": zreg.json()["project"]["id"],
                            "scanners": ["zap"],
                            "authorization_confirmed": True,
                        },
                    )
                    assert zscan.status_code == 202
                    zid = zscan.json()["scan"]["id"]
                    zdetail = None
                    for _ in range(180):
                        cur = zap_client.get(f"/api/v1/scans/{zid}").json()
                        if cur["scan"]["status"] in {"completed", "failed", "cancelled"}:
                            zdetail = cur
                            break
                        time.sleep(1.0)
                    assert zdetail is not None
                    assert zdetail["scan"]["status"] == "completed"
                    assert zdetail["coverages"][0]["status"] == "ran"
                    assert zdetail["scan"]["total_findings"] >= 1
                finally:
                    all_server.shutdown()
                    all_server.server_close()
                return
    finally:
        server.shutdown()
        server.server_close()
