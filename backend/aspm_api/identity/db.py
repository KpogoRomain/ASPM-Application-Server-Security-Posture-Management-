"""Engine, session factory and the UTC datetime type for the identity database."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Iterator, Optional

from sqlalchemy import DateTime, create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker
from sqlalchemy.types import TypeDecorator


class Base(DeclarativeBase):
    pass


class UTCDateTime(TypeDecorator):
    """Always timezone-aware UTC in Python, whatever the database stores (SQLite drops tz)."""
    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value: Optional[datetime], dialect):
        if value is None:
            return None
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)

    def process_result_value(self, value: Optional[datetime], dialect):
        if value is None:
            return None
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)


def create_db_engine(url: str, **kwargs) -> Engine:
    is_sqlite = url.startswith("sqlite")
    if is_sqlite:
        kwargs.setdefault("connect_args", {"check_same_thread": False})
    else:
        kwargs.setdefault("pool_pre_ping", True)
    engine = create_engine(url, **kwargs)
    if is_sqlite:
        @event.listens_for(engine, "connect")
        def _pragmas(dbapi_conn, _):  # noqa: ANN001
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA foreign_keys=ON")
            cur.execute("PRAGMA busy_timeout=5000")
            cur.close()
    return engine


_engine: Optional[Engine] = None
_sessionmaker: Optional[sessionmaker] = None


def init_db(url: str, **engine_kwargs) -> Engine:
    """Create the global engine. Does not create tables: migrations do that (migrate.py)."""
    global _engine, _sessionmaker
    dispose_db()
    _engine = create_db_engine(url, **engine_kwargs)
    _sessionmaker = sessionmaker(_engine, expire_on_commit=False)
    return _engine


def dispose_db() -> None:
    global _engine, _sessionmaker
    if _engine is not None:
        _engine.dispose()
    _engine, _sessionmaker = None, None


def get_engine() -> Engine:
    if _engine is None:
        raise RuntimeError("identity database is not initialised: call init_db(url) at start-up")
    return _engine


def get_sessionmaker() -> sessionmaker:
    if _sessionmaker is None:
        raise RuntimeError("identity database is not initialised: call init_db(url) at start-up")
    return _sessionmaker


def get_db() -> Iterator[Session]:
    """FastAPI dependency: one session per request."""
    with get_sessionmaker()() as session:
        yield session
