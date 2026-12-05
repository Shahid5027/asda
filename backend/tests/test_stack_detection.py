"""Phase 3 tests for static technology stack detection across multiple ecosystems."""

from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core.config import Settings, get_settings
from app.core.database import Base, get_db
from app.main import create_app


def _make_client(tmp_path: Path):
    db_file = tmp_path / "test_stack.db"
    storage_dir = tmp_path / "storage"
    storage_dir.mkdir(parents=True, exist_ok=True)
    engine = create_engine(
        f"sqlite:///{db_file.as_posix()}",
        connect_args={"check_same_thread": False},
        future=True,
    )
    TestingSession = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    Base.metadata.create_all(bind=engine)
    app = create_app()

    def override_get_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_settings] = lambda: Settings(
        database_url=f"sqlite:///{db_file.as_posix()}",
        storage_root=storage_dir,
    )
    return TestClient(app)


def _zip_of(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in files.items():
            zf.writestr(name, content)
    return buf.getvalue()


def test_detects_python_fastapi_and_docker_stack(tmp_path: Path):
    client = _make_client(tmp_path)
    archive = _zip_of(
        {
            "app/main.py": "from fastapi import FastAPI\napp = FastAPI()\n",
            "requirements.txt": "fastapi==0.115.12\nsqlalchemy==2.0.40\n",
            "Dockerfile": "FROM python:3.12-slim\n",
            ".env.example": "DATABASE_URL=sqlite:///db.sqlite3\n",
        }
    )
    res = client.post(
        "/api/v1/projects/upload",
        files={"file": ("fastapi-app.zip", archive, "application/zip")},
    )
    assert res.status_code == 201
    stack = res.json()["project"]["detected_stack"]
    assert "Python" in stack["languages"]
    assert "FastAPI" in stack["frameworks"]
    assert "pip" in stack["package_managers"]
    assert "requirements.txt" in stack["dependency_manifests"]
    assert "Dockerfile" in stack["iac_files"]
    assert "Docker" in stack["build_systems"]
    assert ".env.example" in stack["config_files"]


def test_detects_nextjs_typescript_go_and_terraform(tmp_path: Path):
    client = _make_client(tmp_path)
    pkg = json.dumps(
        {
            "dependencies": {"next": "15.5.0", "react": "19.0.0"},
            "devDependencies": {"tailwindcss": "^4.0.0"},
        }
    )
    archive = _zip_of(
        {
            "web/package.json": pkg,
            "web/tsconfig.json": "{}",
            "web/src/page.tsx": "export default function Page() { return null; }\n",
            "svc/go.mod": "module example.com/svc\nrequire github.com/gin-gonic/gin v1.10.0\n",
            "svc/main.go": "package main\nfunc main() {}\n",
            "infra/main.tf": 'resource "aws_s3_bucket" "b" {}\n',
        }
    )
    res = client.post(
        "/api/v1/projects/upload",
        files={"file": ("polyglot.zip", archive, "application/zip")},
    )
    assert res.status_code == 201
    stack = res.json()["project"]["detected_stack"]
    assert "TypeScript" in stack["languages"]
    assert "Go" in stack["languages"]
    assert "Next.js" in stack["frameworks"]
    assert "React" in stack["frameworks"]
    assert "Gin" in stack["frameworks"]
    assert "Tailwind CSS" in stack["web_technologies"]
    assert "Terraform" in stack["web_technologies"]
    assert "infra/main.tf" in stack["iac_files"]


def test_detects_php_laravel_java_spring_ruby_rails_rust_and_dotnet(tmp_path: Path):
    client = _make_client(tmp_path)
    archive = _zip_of(
        {
            "php/composer.json": '{"require": {"laravel/framework": "^11.0"}}',
            "java/pom.xml": "<project><dependencies><dependency><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>",
            "rust/Cargo.toml": '[package]\nname="api"\n[dependencies]\naxum="0.7"\n',
            "ruby/Gemfile": "gem 'rails'\n",
            "dotnet/Api.csproj": '<Project><ItemGroup><PackageReference Include="Microsoft.AspNetCore.OpenApi" /></ItemGroup></Project>',
        }
    )
    res = client.post(
        "/api/v1/projects/upload",
        files={"file": ("enterprise.zip", archive, "application/zip")},
    )
    assert res.status_code == 201
    stack = res.json()["project"]["detected_stack"]
    assert {"PHP", "Java", "Rust", "Ruby", "C# / .NET"}.issubset(set(stack["languages"]))
    assert {"Laravel", "Spring Boot", "Axum", "Ruby on Rails", "ASP.NET Core"}.issubset(
        set(stack["frameworks"])
    )


def test_handles_unknown_extensions_gracefully(tmp_path: Path):
    client = _make_client(tmp_path)
    archive = _zip_of({"assets/data.custombin": "opaque-content", "README.unknown": "notes"})
    res = client.post(
        "/api/v1/projects/upload",
        files={"file": ("unknown.zip", archive, "application/zip")},
    )
    assert res.status_code == 201
    stack = res.json()["project"]["detected_stack"]
    assert stack["languages"] == []
    assert stack["frameworks"] == []
    assert stack["total_files_scanned"] == 2

    redetect = client.post(f"/api/v1/projects/{res.json()['project']['id']}/detect-stack")
    assert redetect.status_code == 200
