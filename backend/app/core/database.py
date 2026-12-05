"""SQLAlchemy database setup compatible with SQLite (MVP) and PostgreSQL."""

from __future__ import annotations

from collections.abc import Generator
from pathlib import Path
from typing import Any

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.core.config import get_settings


class Base(DeclarativeBase):
    """Declarative base for all CyberShield ORM models."""


def create_db_engine(database_url: str | None = None) -> Engine:
    """Create a SQLAlchemy engine for SQLite or PostgreSQL."""
    settings = get_settings()
    url = database_url or settings.database_url
    connect_args: dict[str, Any] = {}
    if url.startswith("sqlite"):
        connect_args["check_same_thread"] = False
        if url.startswith("sqlite:///"):
            db_path = Path(url.replace("sqlite:///", "", 1))
            if str(db_path) != ":memory:":
                db_path.parent.mkdir(parents=True, exist_ok=True)
    return create_engine(url, connect_args=connect_args, pool_pre_ping=True, future=True)


engine = create_db_engine()
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def init_db(target_engine: Engine | None = None) -> None:
    """Create database tables if they do not exist and ensure lightweight additive columns."""
    import app.models.entities  # noqa: F401
    from sqlalchemy import inspect

    active_engine = target_engine or engine
    Base.metadata.create_all(bind=active_engine)

    # Ensure Phase 15 additive columns exist cleanly on pre-existing local SQLite databases
    inspector = inspect(active_engine)
    if "findings" in inspector.get_table_names():
        existing_cols = {col["name"] for col in inspector.get_columns("findings")}
        with active_engine.begin() as conn:
            if "source_to_sink_trace" not in existing_cols:
                conn.execute(text("ALTER TABLE findings ADD COLUMN source_to_sink_trace TEXT"))
            if "suppression_reason" not in existing_cols:
                conn.execute(text("ALTER TABLE findings ADD COLUMN suppression_reason TEXT"))


def check_db_health(db: Session) -> bool:
    """Execute a lightweight query to confirm database connectivity."""
    db.execute(text("SELECT 1"))
    return True


def get_db() -> Generator[Session, None, None]:
    """Yield a scoped SQLAlchemy session for FastAPI dependency injection."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
