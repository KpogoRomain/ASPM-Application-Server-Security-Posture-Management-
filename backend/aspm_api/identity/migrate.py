"""Run identity migrations from code or the command line.

    python -m aspm_api.identity.migrate upgrade            # to head
    python -m aspm_api.identity.migrate grants             # (re)apply PostgreSQL grants, see grants.py
    python -m aspm_api.identity.migrate current

The URL is read from ASPM_IDENTITY_DB_URL.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

from alembic import command
from alembic.config import Config

HERE = Path(__file__).resolve().parent


def make_config(url: str | None = None, connection=None) -> Config:
    cfg = Config(str(HERE / "alembic.ini"))
    cfg.set_main_option("script_location", str(HERE / "migrations"))
    if url:
        cfg.set_main_option("sqlalchemy.url", url.replace("%", "%%"))
    if connection is not None:
        cfg.attributes["connection"] = connection
    return cfg


def upgrade(url: str | None = None, revision: str = "head", connection=None) -> None:
    command.upgrade(make_config(url, connection), revision)


def downgrade(url: str | None = None, revision: str = "base", connection=None) -> None:
    command.downgrade(make_config(url, connection), revision)


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    cmd = args[0] if args else "upgrade"
    url = os.environ.get("ASPM_IDENTITY_DB_URL")
    if not url:
        print("ASPM_IDENTITY_DB_URL is not set", file=sys.stderr)
        return 2
    if cmd == "upgrade":
        upgrade(url)
    elif cmd == "current":
        command.current(make_config(url), verbose=True)
    elif cmd == "grants":
        from sqlalchemy import create_engine

        from .grants import apply_app_role_grants
        eng = create_engine(url)
        with eng.begin() as conn:
            applied = apply_app_role_grants(conn)
        print("grants applied" if applied else "app role not found or database is not PostgreSQL: nothing done")
        eng.dispose()
    else:
        print(f"unknown command {cmd!r}; use upgrade, current or grants", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
