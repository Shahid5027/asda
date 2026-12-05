"""Phase 2 tests for ZIP upload API and malicious archive protection."""

from __future__ import annotations

import io
import stat
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core.config import Settings, get_settings
from app.core.database import Base, get_db
from app.main import create_app


def _make_upload_client(tmp_path: Path, **setting_overrides):
    db_file = tmp_path / "test_upload.db"
    storage_dir = tmp_path / "storage"
    storage_dir.mkdir(parents=True, exist_ok=True)

    engine = create_engine(
        f"sqlite:///{db_file.as_posix()}",
        connect_args={"check_same_thread": False},
        future=True,
    )
    TestingSession = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    Base.metadata.create_all(bind=engine)

    test_settings = Settings(
        database_url=f"sqlite:///{db_file.as_posix()}",
        storage_root=storage_dir,
        **setting_overrides,
    )
    app = create_app()

    def override_get_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_settings] = lambda: test_settings
    return TestClient(app), storage_dir


def _build_zip_bytes(entries: list[tuple[str, bytes | str, int | None]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content, mode in entries:
            info = zipfile.ZipInfo(name)
            info.compress_type = zipfile.ZIP_DEFLATED
            if mode is not None:
                info.external_attr = mode << 16
            zf.writestr(info, content)
    return buf.getvalue()


def test_valid_zip_upload_and_delete(tmp_path: Path):
    client, storage_dir = _make_upload_client(tmp_path)
    payload = _build_zip_bytes(
        [
            ("app/main.py", "print('hello')\n", None),
            ("app/requirements.txt", "fastapi==0.115.12\n", None),
        ]
    )
    res = client.post(
        "/api/v1/projects/upload",
        data={"name": "Sample Web App"},
        files={"file": ("sample.zip", payload, "application/zip")},
    )
    assert res.status_code == 201
    body = res.json()
    proj = body["project"]
    assert proj["name"] == "Sample Web App"
    assert proj["source_type"] == "zip"
    assert body["extracted_files"] == 2
    assert "app/main.py" in body["sample_paths"]

    workspace = storage_dir / "projects" / proj["id"] / "workspace"
    assert (workspace / "app" / "main.py").is_file()

    get_res = client.get(f"/api/v1/projects/{proj['id']}")
    assert get_res.status_code == 200

    del_res = client.delete(f"/api/v1/projects/{proj['id']}")
    assert del_res.status_code == 200
    assert not (storage_dir / "projects" / proj["id"]).exists()


def test_rejects_zip_path_traversal_and_absolute_paths(tmp_path: Path):
    client, storage_dir = _make_upload_client(tmp_path)
    for evil_name in ("../../evil.txt", "/etc/passwd", "C:\\Windows\\win.ini", "foo/../../bar.py"):
        payload = _build_zip_bytes([(evil_name, "bad", None)])
        res = client.post(
            "/api/v1/projects/upload",
            files={"file": ("evil.zip", payload, "application/zip")},
        )
        assert res.status_code == 400
        assert res.json()["error"] == "unsafe_archive"
    assert not list((storage_dir / "projects").glob("*")) if (storage_dir / "projects").exists() else True


def test_rejects_symlink_entries(tmp_path: Path):
    client, _ = _make_upload_client(tmp_path)
    symlink_mode = stat.S_IFLNK | 0o777
    payload = _build_zip_bytes([("secret_link", "/etc/shadow", symlink_mode)])
    res = client.post(
        "/api/v1/projects/upload",
        files={"file": ("symlink.zip", payload, "application/zip")},
    )
    assert res.status_code == 400
    assert "symlink" in res.json()["message"].lower()


def test_rejects_decompression_bomb_and_excess_files(tmp_path: Path):
    client, _ = _make_upload_client(
        tmp_path,
        max_compression_ratio=5,
        max_single_file_bytes=200_000,
        max_extracted_bytes=200_000,
        max_archive_files=5,
    )
    # Highly compressible repeated buffer (~120 KB) -> ratio far above 5:1
    bomb_payload = _build_zip_bytes([("zeros.txt", b"A" * 120_000, None)])
    bomb_res = client.post(
        "/api/v1/projects/upload",
        files={"file": ("bomb.zip", bomb_payload, "application/zip")},
    )
    assert bomb_res.status_code == 400
    assert "bomb" in bomb_res.json()["message"].lower()

    many_files = _build_zip_bytes([(f"f{i}.txt", f"data-{i}", None) for i in range(6)])
    count_res = client.post(
        "/api/v1/projects/upload",
        files={"file": ("many.zip", many_files, "application/zip")},
    )
    assert count_res.status_code == 400
    assert "file count" in count_res.json()["message"].lower()


def test_rejects_non_zip_or_corrupt_archive(tmp_path: Path):
    client, _ = _make_upload_client(tmp_path)
    bad_ext = client.post(
        "/api/v1/projects/upload",
        files={"file": ("script.sh", b"#!/bin/sh\nwhoami\n", "text/plain")},
    )
    assert bad_ext.status_code == 400

    corrupt = client.post(
        "/api/v1/projects/upload",
        files={"file": ("fake.zip", b"not really a zip archive", "application/zip")},
    )
    assert corrupt.status_code == 400
