"""Start-up and shut-down hooks for the process that serves the API (call from WP1's lifespan)."""
from __future__ import annotations

import logging

from sqlalchemy import text

from . import db as dbmod
from .settings import get_settings

log = logging.getLogger("aspm_api.identity")


def init_identity(*, check_schema: bool = True) -> None:
    """Connect to the identity database (ASPM_IDENTITY_DB_URL) and, by default, refuse to start when the
    migrations have not been applied (python -m aspm_api.identity.migrate upgrade)."""
    s = get_settings()
    dbmod.init_db(s.database_url)
    if check_schema:
        try:
            with dbmod.get_engine().connect() as conn:
                conn.execute(text("SELECT 1 FROM users LIMIT 1"))
                conn.execute(text("SELECT 1 FROM audit_events LIMIT 1"))
        except Exception as exc:                                  # noqa: BLE001
            dbmod.dispose_db()
            raise RuntimeError("identity database is not migrated: run "
                               "`python -m aspm_api.identity.migrate upgrade`") from exc
    with dbmod.get_sessionmaker()() as db:
        from . import bootstrap, runtime_settings
        runtime_settings.apply_overrides(db)               # settings an administrator changed earlier
        s = get_settings()
        if s.bootstrap_require_token:
            # While no administrator exists the one-time token file must be there from the first second, not after
            # the first refused request. Path and expiry are logged; the token never is.
            try:
                bootstrap.prepare_setup_token(db, announce_existing=True)
            except OSError as exc:
                dbmod.dispose_db()
                raise RuntimeError(f"cannot write the setup token file in {bootstrap.token_path().parent} "
                                   f"({type(exc).__name__}); fix ASPM_DATA_DIR or its permissions") from exc
    if s.argon2_memory_kib < 19456 or s.argon2_time_cost < 2:
        log.warning("Argon2id cost is below the OWASP minimum (19 MiB, 2 passes): acceptable for tests only")
    if not s.cookie_secure:
        log.warning("ASPM_COOKIE_SECURE is false: session cookies are sent over plain HTTP (development only)")
    if not s.bootstrap_require_token:
        log.warning("ASPM_BOOTSTRAP_REQUIRE_TOKEN is false: the first administrator can be created by anyone "
                    "who can reach /setup/bootstrap until one exists")


def shutdown_identity() -> None:
    dbmod.dispose_db()
