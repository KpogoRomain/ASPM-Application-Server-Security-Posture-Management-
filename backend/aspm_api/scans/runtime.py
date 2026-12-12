"""Default, read-only access to the orchestrator for the scan service (no mock data).

Uses the `aspm` package as a library: settings, assets.json and tool manifests. It never calls
execute_job and never migrates state.db (the daemon owns the schema).
"""
from __future__ import annotations

import logging
import os
import re
import sqlite3
import threading
from pathlib import Path
from typing import Iterable, Optional

import yaml

from aspm.assets import read_assets_json
from aspm.config import default_config_path, load_settings
from aspm.manifests import load_manifests

from .errors import ScanApiError

log = logging.getLogger(__name__)

# environment variables of the API process whose VALUES must never appear in output
_SECRET_ENV = re.compile(r"(TOKEN|PASS|SECRET|KEY|CREDENTIAL|PWD)", re.I)


def _flag(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() not in ("0", "false", "no", "off", "")


def _strings(node) -> Iterable[str]:
    if isinstance(node, dict):
        for v in node.values():
            yield from _strings(v)
    elif isinstance(node, (list, tuple)):
        for v in node:
            yield from _strings(v)
    elif isinstance(node, (str, int)) and not isinstance(node, bool):
        yield str(node)


class OrchestratorRuntime:
    def __init__(self, config_path: Optional[Path] = None, settings=None):
        self._config_path = config_path
        self._settings = settings                      # tests inject one; production loads it lazily
        self._lock = threading.Lock()

    @property
    def settings(self):
        with self._lock:
            if self._settings is None:
                path = self._config_path or default_config_path()
                try:
                    self._settings = load_settings(path)
                except Exception as e:                      # never show the path or file content
                    log.error("orchestrator settings unavailable: %s", e)
                    raise ScanApiError("UPSTREAM_UNAVAILABLE", "the orchestrator configuration is unavailable",
                                       [{"source": "orchestrator"}])
            return self._settings

    def connect(self) -> sqlite3.Connection:
        db = self.settings.state_db
        if not Path(db).exists():
            raise sqlite3.OperationalError("state.db does not exist yet")
        conn = sqlite3.connect(str(db), timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def runs_dir(self) -> Path:
        return self.settings.data_dir / "runs"

    def raw_retention_days(self) -> int:
        try:
            return int(self.settings.retention.get("raw_outputs_days", 14))
        except (TypeError, ValueError):
            return 14

    def secret_values(self) -> list[str]:
        """Every secret value this process can know: credentials.yml (all values) and secret-looking env vars."""
        vals: set[str] = set()
        if not _flag("ASPM_API_REDACT_FROM_SECRETS_FILE", True):
            return self._env_secrets()                      # switch off: environment only (patterns still apply)
        f = self.settings.secrets_file
        try:
            sig = (f.stat().st_mtime_ns, f.stat().st_size)
        except OSError:
            sig = None
        with self._lock:
            if sig is not None and getattr(self, "_secrets_sig", None) != sig:
                try:
                    self._secrets_cache = set(_strings(yaml.safe_load(f.read_text()) or {}))
                except Exception as e:                              # unreadable: environment + patterns only
                    log.error("credentials file unreadable (%s): masking uses the environment and patterns only",
                              e.__class__.__name__)
                    self._secrets_cache = set()
                self._secrets_sig = sig
            vals |= getattr(self, "_secrets_cache", set()) if sig is not None else set()
        vals |= set(self._env_secrets())
        return sorted(vals)

    @staticmethod
    def _env_secrets() -> list[str]:
        return sorted({v for k, v in os.environ.items() if _SECRET_ENV.search(k) and v and len(v) >= 6})

    def assets(self) -> list:
        return read_assets_json(self.settings.assets_file)[1]

    def manifests(self) -> dict:
        manifests, errors = load_manifests(self.settings.tools_dir)
        if errors:
            log.warning("tool manifests with errors: %s", sorted(errors))
        return manifests


def default_runtime() -> OrchestratorRuntime:
    env = os.environ.get("ASPM_CONFIG")
    return OrchestratorRuntime(Path(env) if env else None)
