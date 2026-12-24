from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from uuid import UUID

from sqlalchemy import Engine, create_engine, text
from sqlalchemy.orm import Session, sessionmaker

_engine: Engine | None = None
_session_factory: sessionmaker[Session] | None = None


def init_engine(database_url: str) -> Engine:
    global _engine, _session_factory
    _engine = create_engine(
        database_url,
        pool_pre_ping=True,
        pool_size=10,
        max_overflow=20,
        future=True,
    )
    _session_factory = sessionmaker(bind=_engine, autoflush=False, autocommit=False, future=True)
    return _engine


def get_engine() -> Engine:
    if _engine is None:
        raise RuntimeError("Database engine is not initialized. Call init_engine() first.")
    return _engine


def dispose_engine() -> None:
    global _engine, _session_factory
    if _engine is not None:
        _engine.dispose()
    _engine = None
    _session_factory = None


@contextmanager
def db_session() -> Iterator[Session]:
    if _session_factory is None:
        raise RuntimeError("Database session factory is not initialized.")
    session = _session_factory()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def set_rls_user(session: Session, user_id: UUID) -> None:
    """Scope the current transaction's PostgreSQL RLS context to one user."""
    session.execute(
        text("SELECT set_config('app.bypass_rls', 'off', true), "
             "set_config('app.current_user_id', :uid, true)"),
        {"uid": str(user_id)},
    )


def set_rls_system(session: Session) -> None:
    """Enable RLS bypass strictly for the current verified system transaction."""
    session.execute(
        text("SELECT set_config('app.bypass_rls', 'on', true), "
             "set_config('app.current_user_id', '', true)"),
    )
