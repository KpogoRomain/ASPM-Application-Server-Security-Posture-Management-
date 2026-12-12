"""App factory.

    create_app()                       production: settings from the environment, WP3 interfaces if installed
    create_app(settings=..., interfaces=..., reader=...)   tests / embedding

The API process is a control plane: it reads the orchestrator (read-only) and never executes scans.
"""
from __future__ import annotations

import importlib
import logging
from contextlib import asynccontextmanager
from typing import Callable, Optional

from fastapi import APIRouter, FastAPI

from . import API_PREFIX, CONTRACT_VERSION, __version__
from .contracts import load_error_registry, load_permission_registry, read_contract_version
from .errors import set_registry
from .handlers import install_adapter_handlers, install_handlers
from .interfaces import Interfaces, PermissionGuard, load_wp3_interfaces
from .middleware import RequestContextMiddleware
from .orchestrator.reader import OrchestratorReader
from .services.registry import Services, discover
from .reports.hooks import report_hook_factory
from .routes import (asset_writes, assets, dashboard, dependencies, findings, integrations, monitoring, reports,
                     schedules, system)
from .routes import commands as commands_routes
from .settings import ApiSettings, load_orchestrator_settings

log = logging.getLogger("aspm_api")

# Routers owned by other packages. Mounted under /api/v1 when the module exists and exposes `router`
# (a fastapi.APIRouter whose paths are relative to /api/v1, e.g. "/auth/login").
# Only identity (WP3) and WP5's scans.router expose a `router` attribute (CHANGELOG 1.2.1); aspm_api.security does not.
OPTIONAL_ROUTER_MODULES = ("aspm_api.identity", "aspm_api.scans.router")


def _mount_optional(api: APIRouter) -> list[str]:
    mounted = []
    for name in OPTIONAL_ROUTER_MODULES:
        try:
            mod = importlib.import_module(name)
        except ModuleNotFoundError as e:
            missing = e.name or ""
            if not (name == missing or name.startswith(missing + ".")):
                raise                              # a missing dependency INSIDE the package: a real bug
            log.info("optional router %s not present (not mounted)", name)
            continue
        router = getattr(mod, "router", None)
        if router is None:
            log.info("module %s has no `router` (nothing to mount)", name)
            continue
        api.include_router(router)
        mounted.append(name)
    return mounted


def _load_csrf_middleware(required: bool):
    """WP3's CsrfCookieMiddleware (aspm_api/security/csrf.py), or None if WP3 is not installed.
    `required` (explicit request) turns "not installed" into an error; a missing library INSIDE WP3 always is one."""
    name = "aspm_api.security.csrf"
    try:
        return importlib.import_module(name).CsrfCookieMiddleware
    except ModuleNotFoundError as e:
        missing = e.name or ""
        if not (name == missing or name.startswith(missing + ".")):
            raise
        if required:
            raise
        log.info("%s (WP3) is not installed: no CSRF cookie middleware", name)
        return None


@asynccontextmanager
async def _lifespan(app: FastAPI):
    """Start the identity layer (WP3) with the process and close it with the process. If its database is not
    reachable or not migrated, init_identity raises and the API does not start: better than answering 500 later.
    Then the command layer: runs left 'queued' or 'running' by a previous process are marked failed."""
    started = False
    if app.state.identity_enabled:
        from aspm_api.identity import init_identity, shutdown_identity
        init_identity()
        started = True
    commands_service = app.state.commands
    if commands_service is not None:
        commands_service.recover_stale()
    try:
        yield
    finally:
        if commands_service is not None:
            commands_service.shutdown()
        if started:
            shutdown_identity()


def _build_command_service(settings: ApiSettings, reader):
    """Production command layer: WP3's command_runs table through SQLAlchemy. Imported here, not at module load:
    it needs sqlalchemy and the identity package."""
    from .commands.service import CommandService
    from .commands.store import SqlCommandStore
    return CommandService(SqlCommandStore(), config_path=settings.orchestrator_config,
                          cwd=getattr(getattr(reader, "settings", None), "root", None))


def create_app(settings: Optional[ApiSettings] = None, *, interfaces: Optional[Interfaces] = None,
               reader: Optional[OrchestratorReader] = None, services: Optional[Services] = None,
               clock: Optional[Callable] = None, start_identity: Optional[bool] = None,
               csrf_cookie: Optional[bool] = None, commands=None) -> FastAPI:
    """start_identity / csrf_cookie: None means "automatic": on in the production path (no `interfaces` injected)
    when WP3 is installed, off when a test injects its own `interfaces`. True/False force the choice.
    commands: a CommandService (tests); in production it is built on WP3's command_runs table when WP3 is installed,
    otherwise there is no command layer and POST /reports and /commands/* are not mounted."""
    settings = settings or ApiSettings.from_env()
    logging.getLogger("aspm_api").setLevel(settings.log_level)

    errors = load_error_registry(settings.contracts_dir)          # ContractError -> the app does not start
    permissions = load_permission_registry(settings.contracts_dir)
    set_registry(errors)

    if reader is None:
        reader = OrchestratorReader(load_orchestrator_settings(settings), clock=clock)
    injected = interfaces is not None
    interfaces = interfaces or load_wp3_interfaces()
    guard = PermissionGuard(interfaces, permissions)
    if services is None:                           # WP4: what exists is mounted, what does not is skipped
        services = discover(getattr(reader, "settings", None))

    # No /docs, /redoc or /openapi.json: "unlisted paths do not exist" (CONTRACTS-001 section 7).
    app = FastAPI(title="ASPM API", version=__version__, docs_url=None, redoc_url=None, openapi_url=None,
                  lifespan=_lifespan)
    # The CSRF cookie goes on ANY response that lacks it, not only /auth/me (CHANGELOG 1.1.1 item 4).
    use_csrf = csrf_cookie if csrf_cookie is not None else (not injected and interfaces.available)
    csrf_mw = _load_csrf_middleware(required=csrf_cookie is True) if use_csrf else None
    if csrf_mw is not None:
        app.add_middleware(csrf_mw)
    app.add_middleware(RequestContextMiddleware)             # added last = outermost: ids and headers wrap everything
    install_handlers(app)
    adapters_present = install_adapter_handlers(app)

    app.state.settings = settings
    app.state.reader = reader
    app.state.interfaces = interfaces
    app.state.permissions = permissions
    app.state.errors = errors
    app.state.guard = guard
    if commands is None and not injected and interfaces.available:
        commands = _build_command_service(settings, reader)
    if commands is not None:
        commands.register_hook("report.generate", report_hook_factory(reader))
    app.state.commands = commands
    app.state.services = services
    app.state.contract_version = read_contract_version(settings.contracts_dir) or CONTRACT_VERSION
    app.state.adapters_present = adapters_present

    api = APIRouter(prefix=API_PREFIX)
    api.include_router(system.build_router(guard))
    api.include_router(assets.build_router(guard))
    api.include_router(schedules.build_router(guard))
    api.include_router(dashboard.build_router(guard, services))
    api.include_router(findings.build_router(guard, services.findings))          # triage 501 always; reads need WP4
    if services.dependencies is not None:
        api.include_router(dependencies.build_router(guard, services.dependencies))
    api.include_router(reports.build_router(guard, interfaces, commands))          # POST /reports only with a command layer
    if commands is not None:
        api.include_router(commands_routes.build_router(guard, interfaces, commands))
        api.include_router(asset_writes.build_sync_router(guard, interfaces, commands))     # POST /assets/sync = a command run
    if services.health is not None:
        api.include_router(integrations.build_router(guard, services.health))
    if services.monitoring is not None:
        api.include_router(monitoring.build_router(guard, services.monitoring))
    if services.asset_write is not None:
        api.include_router(asset_writes.build_router(guard, reader, services.asset_write))
    app.state.mounted_routers = _mount_optional(api)
    app.include_router(api)
    identity_mounted = "aspm_api.identity" in app.state.mounted_routers
    app.state.identity_enabled = (start_identity if start_identity is not None
                                  else (not injected and interfaces.available and identity_mounted))
    app.state.csrf_cookie_enabled = csrf_mw is not None

    if not interfaces.available:
        log.error("identity (WP3) is not installed: all protected routes answer UNAUTHENTICATED")
    return app


def get_asgi_app() -> FastAPI:
    """uvicorn entry point:  uvicorn aspm_api.app:get_asgi_app --factory"""
    return create_app()
