"""Application configuration powered by pydantic-settings."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[3]


class Settings(BaseSettings):
    """Centralized CyberShield runtime configuration."""

    model_config = SettingsConfigDict(
        env_file=(str(PROJECT_ROOT / ".env"), ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_name: str = "CyberShield"
    app_env: str = "development"
    app_version: str = "0.1.0"
    log_level: str = "INFO"
    api_v1_prefix: str = "/api/v1"

    backend_host: str = "127.0.0.1"
    backend_port: int = 8000
    cors_allowed_origins: str = "http://127.0.0.1:3000,http://localhost:3000"

    database_url: str = f"sqlite:///{(PROJECT_ROOT / 'storage' / 'cybershield.db').as_posix()}"
    storage_root: Path = Field(default=PROJECT_ROOT / "storage")
    trivy_cache_dir: Path | None = None

    max_upload_bytes: int = 52_428_800
    max_extracted_bytes: int = 262_144_000
    max_archive_files: int = 10_000
    max_compression_ratio: int = 50
    max_single_file_bytes: int = 10_485_760

    controlled_lab_mode: bool = False
    allow_unverified_passive_scan: bool = True
    scan_deadline_seconds: int = 180

    docker_execution_enabled: bool = True
    worker_memory_limit: str = "1g"
    worker_cpu_limit: float = 1.0
    worker_pids_limit: int = 128
    worker_timeout_seconds: int = 180

    openrouter_api_key: str = ""
    openrouter_model: str = "openai/gpt-4o-mini"
    openrouter_base_url: str = "https://openrouter.ai/api/v1"

    strix_enabled: bool = False

    @field_validator("storage_root", mode="before")
    @classmethod
    def _resolve_storage_root(cls, v: str | Path) -> Path:
        path = Path(v)
        if not path.is_absolute():
            return (PROJECT_ROOT / path).resolve()
        return path.resolve()

    @property
    def cors_origins_list(self) -> list[str]:
        origins = [item.strip() for item in self.cors_allowed_origins.split(",") if item.strip()]
        return [o for o in origins if o != "*"]

    @property
    def ai_configured(self) -> bool:
        return bool(self.openrouter_api_key.strip())


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings."""
    return Settings()
