"""Integration adapters (WP4): DefectDojo, Dependency-Track, Wazuh, health checks, asset writes.

Consumers import the typed interfaces from `aspm_api.adapters.interfaces` (IF-2) and get the implementations from
`get_services(orchestrator_settings)`. An attribute that is None is not implemented yet (or switched off): WP1 does
not mount the matching routes.

Importing this package does NOT import the orchestrator; `get_services` does, lazily.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, Optional

from .interfaces import (AssetWriteService, DependencyService, FindingsService, HealthService, MonitoringService)

log = logging.getLogger("aspm_api.adapters")

__all__ = ["Services", "get_services"]


@dataclass(frozen=True)
class Services:
    findings: Optional[FindingsService] = None
    dependencies: Optional[DependencyService] = None
    monitoring: Optional[MonitoringService] = None
    health: Optional[HealthService] = None
    asset_write: Optional[AssetWriteService] = None


def get_services(orchestrator_settings: Any) -> Services:
    """Build the services from the orchestrator's `Settings` (aspm.config.load_settings).

    Steps A to D: findings, health, dependencies, monitoring and asset_write.
    `asset_write` needs `aspm_api.security.audit_record` (WP3): without it no write is possible, so it stays None. Without
    ASPM_DOJO_WRITE_TOKEN it exists and every write answers UPSTREAM_UNAVAILABLE (not_configured); the read token is
    never used for writes.
    `dependencies` always exists: when Dependency-Track is not configured it answers UPSTREAM_UNAVAILABLE
    (reason not_configured), the same way DefectDojo does without its token.
    No network call happens here: a missing token or an unreachable upstream shows up when a service is used.
    """
    if orchestrator_settings is None:
        log.warning("no orchestrator settings: no adapter services are available")
        return Services()
    from aspm.config import Secrets

    from .config import load_dojo_read_config, load_dojo_write_config, load_dt_read_config, load_wazuh_read_config
    from .asset_write import DojoAssetWriteService
    from .dojo_client import MissingCredentialClient, ReadDojoClient, WriteDojoClient
    from .dojo_findings import DojoFindingsService
    from .dojo_index import DojoIndex
    from .dt_client import MissingDTClient, ReadDTrackClient
    from .dt_deps import DTrackDependencyService
    from .health import OrchestratorHealthService
    from .wazuh_client import MissingWazuhClient, ReadWazuhIndexer, ReadWazuhManagerAPI
    from .wazuh_monitoring import WazuhMonitoringService

    s = orchestrator_settings
    secrets = Secrets(s.secrets_file)
    cfg = load_dojo_read_config(s, secrets)
    client = (ReadDojoClient(cfg.url, cfg.token, cfg.verify_tls, cfg.timeout) if cfg.token
              else MissingCredentialClient())
    if not cfg.token:
        log.warning("%s is not set: DefectDojo reads answer UPSTREAM_UNAVAILABLE until it is", cfg.token_env)
    index = DojoIndex(client, lambda: _asset_names(s))
    dt_cfg = load_dt_read_config(s, secrets)
    dt_client = (ReadDTrackClient(dt_cfg.url, dt_cfg.key, dt_cfg.verify_tls, dt_cfg.timeout) if dt_cfg.configured
                 else MissingDTClient())
    wz = load_wazuh_read_config(s, secrets)
    indexer = (ReadWazuhIndexer(wz.indexer_url, wz.indexer_user, wz.indexer_pass, wz.verify, wz.timeout)
               if wz.indexer_configured else MissingWazuhClient())
    manager = (ReadWazuhManagerAPI(wz.api_url, wz.api_user, wz.api_pass, wz.verify, wz.timeout)
               if wz.api_configured else MissingWazuhClient())
    asset_write = _asset_write_service(s, secrets, load_dojo_write_config, WriteDojoClient, MissingCredentialClient,
                                       DojoAssetWriteService)
    return Services(findings=DojoFindingsService(client, index, public_url=cfg.public_url),
                    asset_write=asset_write,
                    monitoring=WazuhMonitoringService(indexer, manager, index=wz.index),
                    dependencies=DTrackDependencyService(dt_client, lambda: set(_asset_names(s).values()),
                                                         public_url=dt_cfg.public_url),
                    health=OrchestratorHealthService(s, secrets, dojo=client))


def _asset_names(settings: Any) -> dict[int, str]:
    """Product id -> asset name from the orchestrator's cache file (read only). Missing file: empty."""
    from aspm.assets import read_assets_json
    try:
        return {a.id: a.name for a in read_assets_json(settings.assets_file)[1]}
    except FileNotFoundError:
        return {}


def _asset_write_service(s: Any, secrets: Any, load_cfg: Any, write_client_cls: Any, missing_cls: Any, service_cls: Any):
    try:
        from aspm_api.security import audit_record          # IF-1: WP3. No audit, no writes.
    except ImportError:
        log.warning("aspm_api.security.audit_record is not available: asset writes are switched off")
        return None
    from aspm.manifests import load_manifests
    cfg = load_cfg(s, secrets)
    if cfg.token:
        client = write_client_cls(cfg.url, cfg.token, cfg.verify_tls, cfg.timeout)
    else:
        client = missing_cls()
        log.warning("%s is not set: asset writes answer UPSTREAM_UNAVAILABLE until it is", cfg.token_env)
    return service_cls(client, s, lambda: load_manifests(s.tools_dir)[0], audit_record)
