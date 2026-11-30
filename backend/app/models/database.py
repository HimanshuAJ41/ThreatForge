"""Database initialization and session management."""
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, scoped_session
from pathlib import Path
from config import get_settings

from app.models.report import Base

_engine = None
_session_factory = None


def get_engine():
    """Get or create SQLAlchemy engine."""
    global _engine
    if _engine is None:
        settings = get_settings()
        # Use PostgreSQL for V2
        db_url = f"postgresql://{settings.POSTGRES_USER}:{settings.POSTGRES_PASSWORD}@{settings.POSTGRES_HOST}:{settings.POSTGRES_PORT}/{settings.POSTGRES_DB}"
        _engine = create_engine(db_url, echo=settings.FLASK_DEBUG)
    return _engine


def get_session_factory():
    """Get or create session factory."""
    global _session_factory
    if _session_factory is None:
        _session_factory = scoped_session(sessionmaker(bind=get_engine()))
    return _session_factory


def init_db():
    """Initialize database tables and run lightweight migrations."""
    engine = get_engine()
    Base.metadata.create_all(engine)

    # Lightweight migrations for newly added model columns
    from sqlalchemy import text
    try:
        with engine.connect() as conn:
            conn.execute(text("ALTER TABLE reports ADD COLUMN IF NOT EXISTS reverse_engineering JSON;"))
            conn.execute(text("ALTER TABLE reports ADD COLUMN IF NOT EXISTS sandbox_report JSON;"))
            conn.commit()
    except Exception as e:
        print(f"[DB Migration Warning] {e}")


def get_db_session():
    """Get a new database session."""
    return get_session_factory()()


def close_db_session():
    """Close the current session."""
    session_factory = get_session_factory()
    session_factory.remove()