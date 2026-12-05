"""Static technology stack detection from file signatures and dependency manifests.

Never executes target project code, package managers, or build scripts.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

_MAX_READ_BYTES = 256 * 1024
_SKIP_DIRS = frozenset({".git", "__pycache__", "node_modules", ".venv", "venv", ".next", "dist", "build"})

_EXTENSION_LANGUAGES: dict[str, str] = {
    ".py": "Python",
    ".pyw": "Python",
    ".js": "JavaScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".jsx": "JavaScript",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".php": "PHP",
    ".phtml": "PHP",
    ".java": "Java",
    ".kt": "Kotlin",
    ".go": "Go",
    ".rs": "Rust",
    ".rb": "Ruby",
    ".cs": "C# / .NET",
    ".fs": "F# / .NET",
    ".html": "HTML",
    ".htm": "HTML",
    ".css": "CSS",
    ".scss": "CSS",
    ".sh": "Shell",
    ".sql": "SQL",
}

_MANIFEST_FILENAMES = frozenset(
    {
        "requirements.txt",
        "requirements-dev.txt",
        "pyproject.toml",
        "setup.py",
        "setup.cfg",
        "pipfile",
        "pipfile.lock",
        "poetry.lock",
        "uv.lock",
        "package.json",
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "composer.json",
        "composer.lock",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "go.mod",
        "go.sum",
        "cargo.toml",
        "cargo.lock",
        "gemfile",
        "gemfile.lock",
        "packages.config",
    }
)

_CONFIG_FILENAMES = frozenset(
    {
        ".env",
        ".env.example",
        ".env.local",
        "tsconfig.json",
        "nginx.conf",
        ".htaccess",
        "next.config.js",
        "next.config.mjs",
        "next.config.ts",
        "vite.config.js",
        "vite.config.ts",
        "webpack.config.js",
        "tailwind.config.js",
        "tailwind.config.ts",
        "eslint.config.mjs",
        ".eslintrc.json",
        "settings.py",
        "application.yml",
        "application.yaml",
        "application.properties",
    }
)


def _safe_read_text(path: Path) -> str:
    try:
        with open(path, "rb") as handle:
            data = handle.read(_MAX_READ_BYTES)
        return data.decode("utf-8", errors="replace")
    except OSError:
        return ""


def _inspect_python_text(
    text: str,
    frameworks: set[str],
    pkg_managers: set[str],
    web_tech: set[str],
) -> None:
    lower = text.lower()
    if re.search(r"\bdjango\b", lower):
        frameworks.add("Django")
    if re.search(r"\bflask\b", lower):
        frameworks.add("Flask")
    if re.search(r"\bfastapi\b", lower):
        frameworks.add("FastAPI")
    if re.search(r"\bsqlalchemy\b", lower):
        web_tech.add("SQLAlchemy")
    if "[tool.poetry]" in lower:
        pkg_managers.add("Poetry")


def _inspect_package_json(
    text: str,
    frameworks: set[str],
    build_systems: set[str],
    web_tech: set[str],
) -> None:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return
    if not isinstance(data, dict):
        return
    deps: dict[str, Any] = {}
    for key in ("dependencies", "devDependencies", "peerDependencies"):
        section = data.get(key)
        if isinstance(section, dict):
            deps.update(section)
    names = {k.lower() for k in deps}

    if "next" in names:
        frameworks.add("Next.js")
    if "react" in names or "react-dom" in names:
        frameworks.add("React")
    if "express" in names:
        frameworks.add("Express")
    if "@nestjs/core" in names:
        frameworks.add("NestJS")
    if "vue" in names:
        frameworks.add("Vue.js")
    if "@angular/core" in names:
        frameworks.add("Angular")
    if "vite" in names:
        build_systems.add("Vite")
    if "webpack" in names:
        build_systems.add("Webpack")
    if "tailwindcss" in names:
        web_tech.add("Tailwind CSS")
    if "graphql" in names or "@apollo/server" in names:
        web_tech.add("GraphQL")


def _inspect_composer_json(text: str, frameworks: set[str]) -> None:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return
    if not isinstance(data, dict):
        return
    req = {}
    for key in ("require", "require-dev"):
        section = data.get(key)
        if isinstance(section, dict):
            req.update(section)
    names = {k.lower() for k in req}
    if "laravel/framework" in names:
        frameworks.add("Laravel")
    if any(n.startswith("symfony/") for n in names):
        frameworks.add("Symfony")


def detect_technology_stack(workspace_dir: Path) -> dict[str, Any]:
    """Inspect files inside workspace_dir statically and classify the stack."""
    if not workspace_dir.exists() or not workspace_dir.is_dir():
        return {
            "languages": [],
            "frameworks": [],
            "package_managers": [],
            "dependency_manifests": [],
            "build_systems": [],
            "config_files": [],
            "iac_files": [],
            "web_technologies": [],
            "total_files_scanned": 0,
        }

    languages: set[str] = set()
    frameworks: set[str] = set()
    pkg_managers: set[str] = set()
    manifests: list[str] = []
    build_systems: set[str] = set()
    config_files: list[str] = []
    iac_files: list[str] = []
    web_tech: set[str] = set()
    total_files = 0

    resolved_root = workspace_dir.resolve()

    for root, dirs, files in os.walk(resolved_root):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
        for filename in sorted(files):
            file_path = Path(root) / filename
            if file_path.is_symlink():
                continue
            total_files += 1
            rel = file_path.relative_to(resolved_root).as_posix()
            lower_name = filename.lower()
            ext = file_path.suffix.lower()

            if ext in _EXTENSION_LANGUAGES:
                languages.add(_EXTENSION_LANGUAGES[ext])

            if lower_name in _MANIFEST_FILENAMES:
                manifests.append(rel)

            if lower_name in _CONFIG_FILENAMES or lower_name.startswith(".env"):
                config_files.append(rel)

            # Package manager / ecosystem heuristics
            if lower_name in ("requirements.txt", "requirements-dev.txt", "setup.py", "setup.cfg"):
                languages.add("Python")
                pkg_managers.add("pip")
                _inspect_python_text(_safe_read_text(file_path), frameworks, pkg_managers, web_tech)
            elif lower_name == "pyproject.toml":
                languages.add("Python")
                pkg_managers.add("pip / PEP 621")
                _inspect_python_text(_safe_read_text(file_path), frameworks, pkg_managers, web_tech)
            elif lower_name in ("pipfile", "pipfile.lock"):
                languages.add("Python")
                pkg_managers.add("Pipenv")
            elif lower_name == "poetry.lock":
                languages.add("Python")
                pkg_managers.add("Poetry")
            elif lower_name == "uv.lock":
                languages.add("Python")
                pkg_managers.add("uv")
            elif lower_name == "package.json":
                pkg_managers.add("npm / Node.js")
                frameworks.add("Node.js")
                _inspect_package_json(_safe_read_text(file_path), frameworks, build_systems, web_tech)
            elif lower_name == "package-lock.json":
                pkg_managers.add("npm")
            elif lower_name == "yarn.lock":
                pkg_managers.add("Yarn")
            elif lower_name == "pnpm-lock.yaml":
                pkg_managers.add("pnpm")
            elif lower_name == "composer.json":
                languages.add("PHP")
                pkg_managers.add("Composer")
                _inspect_composer_json(_safe_read_text(file_path), frameworks)
            elif lower_name == "pom.xml":
                languages.add("Java")
                pkg_managers.add("Maven")
                build_systems.add("Maven")
                if "spring-boot" in _safe_read_text(file_path).lower():
                    frameworks.add("Spring Boot")
            elif lower_name in ("build.gradle", "build.gradle.kts"):
                languages.add("Java")
                pkg_managers.add("Gradle")
                build_systems.add("Gradle")
                if "org.springframework.boot" in _safe_read_text(file_path).lower():
                    frameworks.add("Spring Boot")
            elif lower_name == "go.mod":
                languages.add("Go")
                pkg_managers.add("Go Modules")
                mod_txt = _safe_read_text(file_path).lower()
                if "github.com/gin-gonic/gin" in mod_txt:
                    frameworks.add("Gin")
                if "github.com/gofiber/fiber" in mod_txt:
                    frameworks.add("Fiber")
            elif lower_name == "cargo.toml":
                languages.add("Rust")
                pkg_managers.add("Cargo")
                cargo_txt = _safe_read_text(file_path).lower()
                if "actix-web" in cargo_txt:
                    frameworks.add("Actix Web")
                if "axum" in cargo_txt:
                    frameworks.add("Axum")
            elif lower_name == "gemfile":
                languages.add("Ruby")
                pkg_managers.add("Bundler")
                if "rails" in _safe_read_text(file_path).lower():
                    frameworks.add("Ruby on Rails")
            elif ext in (".csproj", ".sln"):
                languages.add("C# / .NET")
                pkg_managers.add("NuGet")
                build_systems.add("MSBuild / dotnet")
                if ext == ".csproj" and "microsoft.aspnetcore" in _safe_read_text(file_path).lower():
                    frameworks.add("ASP.NET Core")
            elif lower_name == "makefile":
                build_systems.add("Make")

            # Web / IaC detection
            if lower_name == "dockerfile" or lower_name.startswith("dockerfile."):
                iac_files.append(rel)
                build_systems.add("Docker")
            elif lower_name.startswith("docker-compose") and ext in (".yml", ".yaml"):
                iac_files.append(rel)
                build_systems.add("Docker Compose")
            elif ext in (".tf", ".tfvars"):
                iac_files.append(rel)
                web_tech.add("Terraform")
            elif ext in (".yml", ".yaml"):
                if "/.github/workflows/" in f"/{rel}" or rel.startswith(".github/workflows/"):
                    iac_files.append(rel)
                else:
                    yaml_txt = _safe_read_text(file_path)
                    if "apiVersion:" in yaml_txt and "kind:" in yaml_txt:
                        iac_files.append(rel)
                        web_tech.add("Kubernetes")
                    elif "openapi:" in yaml_txt or "swagger:" in yaml_txt:
                        config_files.append(rel)
                        web_tech.add("OpenAPI")
            elif lower_name == "nginx.conf":
                web_tech.add("Nginx")
            elif lower_name == ".htaccess":
                web_tech.add("Apache HTTPD")
            elif ext == ".py" and "Python" in languages and len(frameworks) < 5:
                # Lightweight signature check in .py files without executing them
                py_head = _safe_read_text(file_path)[:8192]
                if "from fastapi" in py_head or "import fastapi" in py_head:
                    frameworks.add("FastAPI")
                if "from flask" in py_head or "import flask" in py_head:
                    frameworks.add("Flask")
                if "from django" in py_head or "import django" in py_head:
                    frameworks.add("Django")

    return {
        "languages": sorted(languages),
        "frameworks": sorted(frameworks),
        "package_managers": sorted(pkg_managers),
        "dependency_manifests": manifests[:100],
        "build_systems": sorted(build_systems),
        "config_files": sorted(set(config_files))[:100],
        "iac_files": sorted(set(iac_files))[:100],
        "web_technologies": sorted(web_tech),
        "total_files_scanned": total_files,
    }
