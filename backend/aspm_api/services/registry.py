"""Discovery of WP4's services (IF-2, canonical definition: aspm_api/adapters/interfaces.py).

    aspm_api.adapters.get_services(orchestrator_settings)
        -> an object with the optional attributes findings, dependencies, monitoring, health, asset_write

A missing module, a missing `get_services` or a missing attribute means "not delivered yet": the routes that
need it are simply not mounted. An ImportError *inside* an existing WP4 package is a real bug and is not hidden.
"""
from __future__ import annotations

import importlib
import logging
from dataclasses import dataclass
from typing import Any, Optional

log = logging.getLogger("aspm_api.services")
_MODULE = "aspm_api.adapters"


@dataclass(frozen=True)
class Services:
    findings: Optional[Any] = None          # interfaces.FindingsService
    dependencies: Optional[Any] = None      # interfaces.DependencyService
    monitoring: Optional[Any] = None        # interfaces.MonitoringService
    health: Optional[Any] = None            # interfaces.HealthService
    asset_write: Optional[Any] = None       # interfaces.AssetWriteService


def discover(orchestrator_settings: Any) -> Services:
    try:
        mod = importlib.import_module(_MODULE)
    except ModuleNotFoundError as e:
        if e.name not in (_MODULE, _MODULE.split(".")[0]):
            raise
        log.info("%s (WP4) is not installed: its routes are not mounted", _MODULE)
        return Services()
    factory = getattr(mod, "get_services", None)
    if factory is None:
        log.warning("%s has no get_services(): its routes are not mounted", _MODULE)
        return Services()
    found = factory(orchestrator_settings)
    return Services(**{name: getattr(found, name, None) for name in Services.__dataclass_fields__})
