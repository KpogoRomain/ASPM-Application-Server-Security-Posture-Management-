"""Alembic environment for the identity database.

URL order: a connection passed in config.attributes['connection'] (tests), then the
'sqlalchemy.url' option set by migrate.py, then ASPM_IDENTITY_DB_URL.
"""
from __future__ import annotations

import os

from alembic import context
from sqlalchemy import engine_from_config, pool

from aspm_api.identity import models  # noqa: F401  (registers the tables)
from aspm_api.identity.db import Base

config = context.config
target_metadata = Base.metadata
VERSION_TABLE = "alembic_version_identity"      # never collides with another package's migrations


def _url() -> str:
    url = config.get_main_option("sqlalchemy.url") or os.environ.get("ASPM_IDENTITY_DB_URL", "")
    if not url:
        raise RuntimeError("set ASPM_IDENTITY_DB_URL to the identity database URL")
    return url


def run_migrations_offline() -> None:
    context.configure(url=_url(), target_metadata=target_metadata, literal_binds=True,
                      version_table=VERSION_TABLE, dialect_opts={"paramstyle": "named"})
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    connection = config.attributes.get("connection")
    if connection is not None:
        context.configure(connection=connection, target_metadata=target_metadata, version_table=VERSION_TABLE)
        with context.begin_transaction():
            context.run_migrations()
        return
    section = config.get_section(config.config_ini_section) or {}
    section["sqlalchemy.url"] = _url()
    engine = engine_from_config(section, prefix="sqlalchemy.", poolclass=pool.NullPool)
    with engine.connect() as conn:
        context.configure(connection=conn, target_metadata=target_metadata, version_table=VERSION_TABLE)
        with context.begin_transaction():
            context.run_migrations()
    engine.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
